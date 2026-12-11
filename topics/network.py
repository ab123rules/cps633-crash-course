from topics import Q

TOPIC = {
    "id": "network",
    "title": "Network security",
    "nav": "Network security",
    "week": "Week 9",
    "exam": "Exam list: network protocols, OSI and TCP/IP stacks, encryption in networks, VPN, SSH/SSL, IPsec, Diffie-Hellman in IPsec",
    "summary": "How the OSI and TCP/IP stacks work, what goes wrong in networks (from port scans to SYN floods), and the controls: link versus end-to-end encryption, VPNs, SSH, SSL, IPsec with AH, ESP and IKE, Kerberos, firewalls, IDSs and secure email.",
    "notes": r"""
## Network basics (Week 9, Part I)
- **Host**: a computer reachable over the network. **Node**: can include several hosts. **Link**: connects hosts.
- Network characteristics that matter for security: **anonymity** of users, **automation** (little human supervision), shortened distance, **opaqueness** (you don't know what you're talking to), **routing diversity** (dynamic routes). Boundary, ownership and control are hard or impossible to specify.
- Media: twisted pair (UTP) copper, coaxial, Ethernet cable, **optical fibre** (light pulses, less interference, hard to tap), **wireless** (802.11), **microwave** (line of sight, hops of 48 to 50 km, signal spreads through the air), infrared, Bluetooth (under 10 m), **satellites** (GEO good for TV, bad for phones because of delay; LEO).

## Protocol stacks
A **protocol** is a mutually agreed set of rules for communicating; it hides the "how". In a **protocol stack** each layer uses the layer below and each lower layer **encapsulates** the higher one in a header and/or trailer. Layers at the same level on two machines are **peers**.

| OSI layer | Name | Activity |
| 7 | Application | User-level messages |
| 6 | Presentation | Standardized data appearance, compression, character conversion, cryptography |
| 5 | Session | Sessions / logical connections, message sequencing, recovery |
| 4 | Transport | Flow control, end-to-end error detection and correction, priority |
| 3 | Network | Routing; breaks messages into same-sized packets; adds source and destination addresses |
| 2 | Data link | Reliable delivery over the medium; frames; adds source and destination **MAC addresses** |
| 1 | Physical | Transmits bits over the medium |

TIP: Week 9's email walk-through: Outlook formats [header, body] at layer 7, layer 6 compresses and encrypts, layer 4 adds error codes, layer 3 adds IP addresses and makes packets, layer 2 adds your NIC's and your router's MAC addresses and makes frames, layer 1 sends bits. The receiver undoes it bottom-up.

- **TCP/IP** was built for what became the Internet. It is defined by protocols, not layers, but maps to four: **application, host-to-host (end-to-end) transport, internet, physical**. Encapsulation: data, then UDP/TCP header, then IP header, then frame header and footer.
- **TCP** header: source and destination **port**, **sequence number**, **acknowledgement number**, flags. **UDP** is connectionless: faster and smaller, no error checking or correction, **8 bytes** of control information versus **24** for TCP.
- **Ports**: 21 FTP, 23 Telnet, 25 SMTP (email), 80 HTTP, 110 POP, 161 SNMP.
- Over TCP: SMTP, HTTP, FTP, Telnet. Over UDP: SNMP, Syslog, Time.
- **IPv4 addresses** are 32 bits (four 8-bit groups, e.g. 141.218.143.10); names like cs.torontomu.ca are resolved right to left starting from the **top-level domain**. **IPv6** uses 128-bit addresses.
- **LAN** (small, under 100 users, within 3 km, one owner, physically protected), **WAN** (single control, wide area, physically exposed), **internetwork** (network of networks; the Internet), **intranet** (restricted).
- Topologies: **common bus** (every message reaches every node), **star/hub** (a central traffic controller sees all traffic and can defeat covert channels), **ring** (no central control; two paths between nodes).

## Why networks are vulnerable
Attacker anonymity, many points of origin and target, resource and workload sharing, complexity, unknown or dynamic perimeter, unknown paths, and non-uniform policies for hosts in several networks.

Attacker motives (method, opportunity, motive): challenge/power, fame, money/espionage, ideology (**hacktivism** disrupts without serious damage; **cyberterrorism** intends serious harm).

## Threat precursors (how attackers prepare)
- **Port scan** (e.g. nmap): which ports and services respond, which OS and applications run, so which known vulnerabilities exist.
- **Social engineering**: using social skills to get someone to reveal information or do something; often impersonates an insider and exploits urgency.
- **Reconnaissance**: dumpster diving, eavesdropping, befriending key staff.
- **OS and application fingerprinting**: peculiar responses reveal the maker, name and version.
- Bulletin boards and chats; available (vendor) documentation.

## Threats in transit
- **Eavesdropping**; **passive wiretapping** (listening) and **active wiretapping** (injecting messages).
- Cable: packet sniffers read every packet on a LAN; inductance (radiation); splicing (detectable by impedance change). Microwave and satellite signals disperse widely; wireless can be intercepted 100 to 200 ft away. Optical fibre is the hardest.

## Impersonation versus spoofing
- **Impersonation**: the attacker **foils** authentication and takes on a valid identity. Six ways: guessing (dictionary, default or weak passwords), eavesdropping (so send password hashes, not passwords), circumventing authentication (e.g. a buffer overflow skipping the password check), lack of authentication (Unix .rhosts trusted hosts; guest accounts), well-known authentication (default maintenance passwords), trusted authentication (each delegation is a hole).
- **Spoofing**: the attacker pretends to be a valid entity **without** foiling authentication. Three types:
  - **Masquerading**: a host pretends to be another (BlueBank.com mimicking Blue-Bank.com; xyz.net for xyz.com).
  - **Session hijacking**: intercepting and carrying on a session that a legitimate entity began.
  - **Man-in-the-middle**: like hijacking, but the attacker is in the session **from its start** (swapping public keys between Alice and the key distributor).

## Message threats
- Confidentiality: eavesdropping, impersonation, **misdelivery** (network flaw or human error; avoid cryptic addresses), **exposure** (buffers, routers, gateways), **traffic flow analysis** (heavy traffic from one node may reveal a headquarters even if content is unknown).
- Integrity: **fabrication** (change part or all of a message, replace it, **replay** an old one, combine old pieces, change the apparent source, destroy it) and **noise** (unintentional; handled by error-correcting codes and retransmission).

## Denial of service (attacks on availability)
- Non-malicious (a cut line, noise) or malicious: **physical** (deliberately cut lines) or **electronic**.
- **SYN flood**: TCP's three-way handshake is SYN, SYN+ACK, ACK. The destination keeps a **SYN_RECV queue** of half-open connections. The attacker sends many SYNs and never answers the SYN+ACKs, the queue fills, and legitimate connections are refused.
- **Traffic redirection**: a captured router falsely advertises the best path. Dropping some packets is a **packet-dropping attack**; dropping all is a **blackhole** attack. DNS attacks also redirect.
- **DDoS**: stage 1, plant Trojans on many machines (**zombies**); stage 2, order them to attack a victim, each with its own kind of DoS (SYN flood, smurf...).

## Network security controls (Part II)
- Threat analysis: analyze components and interactions, analyze possible damage to C-I-A, hypothesize attacks.
- Architecture: **segmentation** (subnets/VLANs; e-commerce parts on separate hosts; separate production, testing and development), **redundancy** (a backup web server), eliminating **single points of failure** (a database split over 20 hosts keeps 95% available if one fails).

## Link versus end-to-end encryption
| | Link encryption | End-to-end (e2e) encryption |
| Between | Two hosts (each link) | Two applications |
| OSI layer | 1 (or 2) | 7 (or 6) |
| Inside sender, receiver and intermediate hosts | **Plaintext** (exposed at layers 2-7) | **Ciphertext** (protected inside intermediate hosts) |
| What's encrypted | All traffic on the link, including headers | Only the user's data; headers and trailers exposed |
| Who must decrypt | Every host along the path | Only the receiving application |
| Visible to the user | No (transparent) | Yes, done by the application or OS in software |
| Best when | The transmission line is the weak point and hosts are reasonably secure | Lines and intermediate hosts are insecure |

With asymmetric keys, e2e needs fewer keys: n key pairs versus n(n - 1)/2 symmetric keys.

## VPN
A **virtual private network** is a connection over a public network that feels like a private one: "logical link" encryption, or e2e encryption between client and server, protecting the remote user's connection. Scenario: (1) the client authenticates to the **firewall** (which passes the data to an authentication server), (2) the firewall replies with an encryption key after negotiating a session key, (3) client and server talk through the **encrypted tunnel**. The VPN only allows "private" accesses.

## SSH (Secure Shell)
Authenticated, encrypted communication with a shell / OS command interpreter. Originally for Unix; replaces insecure **Telnet, rlogin and rsh**. Protects against spoofing (masquerading, session hijacking, MITM) and message modification. The two ends **negotiate** the encryption algorithm (DES, IDEA, AES) and the authentication technique (public key, Kerberos).

## SSL (Secure Socket Layer)
Sits between the application and TCP/IP. Gives **server authentication**, **optional client authentication**, and an encrypted channel for the session. The most widely used secure protocol on the Internet. Handshake:
1. Client: Hello-C, random Rand-C, the cipher and hash algorithms it supports.
2. Server: Hello-S, Rand-S, the cipher and hash it **selected** from the client's list, its **certificate** (X.509v3) and public key, optionally a request for the client's certificate.
3. Client verifies the server's certificate, optionally sends its own, and sends a **pre-master secret encrypted under the server's public key**.
4. Both compute the **master secret** from the pre-master secret, constant strings, Rand-C and Rand-S using SHA, and switch to encrypted communication with it as the **session key** for as long as they stay connected. Week 9 notes it is potentially vulnerable to MITM.

## IPsec
The standard for securing IP by encrypting and/or authenticating **all IP packets**. Public and scrutinized; protects against spoofing (including session hijacking) and eavesdropping. Works for IPv4 and IPv6 and protects **everything above the IP layer** (TCP, UDP) transparently: no changes to TCP or UDP. Used for VPNs, e2e encryption and network management.
- **Security association (SA)**: the set of security parameters for a **one-way** channel, so two-way traffic needs **two SAs**. Contents: encryption algorithm and mode (e.g. DES in CBC), key, parameters such as the IV, authentication protocol and key, **SA lifespan** (so long sessions can pick a new key), address of the other end, sensitivity level of the data.
- **SPI** (security parameter index): a data structure on each host used to select one of its SAs.
- **AH** (authentication header): **authentication only**; authenticates the sender.
- **ESP** (encapsulated security payload): **encryption only, or encryption plus authentication**. The IP layer wraps the TCP header and data in ESP, adds an IP header, and passes it down.
- **ISAKMP** is IPsec's key management (simple, flexible, scalable; a distinct key per SA), implemented by **IKE** (Internet Key Exchange). IKE agrees on protocols, ciphers, authentication algorithms and keys (e.g. ESP, triple DES, SHA-1) using a **Diffie-Hellman** exchange: both know g; X sends g^x, Y sends g^y; each computes (g^y)^x = (g^x)^y (mod n); then they exchange identities and **certificates**, derive the key, and enter the SA.
- **Transport mode vs tunnel mode** (textbook background, not spelled out on the slides): transport mode protects the payload of the original IP packet and keeps the original IP header (host to host); tunnel mode wraps the whole original packet, header included, inside a new packet with a new IP header, which is how gateway-to-gateway VPNs work.

## Signed code and strong authentication
- **Signed code**: a trusted third party appends a digital signature to code, and users check it with PKI. Code security is still not guaranteed.
- Strong authentication: **one-time passwords**, **challenge-response**, **digital distributed authentication** (DEC: authenticate non-human entities; public keys, sequence numbers against replay, then a symmetric session key K sent as E(K, KPUB-A)), and **Kerberos**.
- **Kerberos** (MIT): a central server issues **tickets** (authenticated, unforgeable, non-replayable). The user's identity goes to the Kerberos server, which returns the session key and ticket for the **ticket-granting server (T-GS)** encrypted under the user's password; if the workstation can decrypt it, the user is authenticated. Strengths: no passwords sent over the network, protection against spoofing, limited ticket lifetimes, **timestamps** against replay, mutual authentication. Weaknesses: needs the T-GS continuously available, needs trust between T-GS and servers, needs timely transactions, a subverted workstation can replay passwords, password guessing still works, scales poorly, and all applications must be compatible.

## Access controls, firewalls and IDS
- **Router ACLs** can block traffic from host S to host D, but routers are built for routing, so use them only for specific known threats.
- **Firewalls** screen what routers can't: all traffic in and out must pass through, only authorized traffic passes, and the firewall itself must be immune to penetration (a trusted, minimal system on a dedicated device). Techniques: service control, traffic filtering by IP address and TCP port, user control, behaviour control (spam filtering).
  - **Packet filters** see only IP addresses and port numbers (the transport protocol type). They can't allow some Telnet commands and block others.
  - **Application proxies** (gateways) see the whole packet, are stateful across packets, and act as the protected host (asking an outside Telnet user for an ID and password, then logging in on their behalf). **Guards** are the most sophisticated proxies, limited only by what is computable (e.g. capping a student's emails per week).
  - **Personal firewalls** protect a single host (an application such as Norton or McAfee), complementing the network firewall.
  - Hardware firewalls: more common, at router level, more expensive and harder to configure. Software firewalls: single workstations, cheaper, easier.
- **IDS**: intrusion prevention is the first line of defence, intrusion **detection** the second. An IDS monitors activity to detect outsiders breaking in or insiders misusing rights, runs in **stealth mode**, and has an alarm interface on a separate control network plus a monitoring interface.
  - **Host-based** (one host) vs **network-based** (a standalone device watching a subnet).
  - **Signature-based**: matches known attack patterns (e.g. SYN to port 80, SYN to port 25... is a port scan). Can't detect unknown attacks, can be evaded by padding the attack, and raises false alarms.
  - **Anomaly-based** (heuristic): models acceptable behaviour and alarms on deviations; the admin can teach it. **Misuse** detection (a subset) models unacceptable behaviour (copying the password file). **Hybrid** combines both.
  - Responses: monitor and collect data, protect (reduce exposure), call a human. Limits: avoidance strategies, and balancing false alarms against missed attacks.
- **Honeypot**: a system deliberately built with flaws to attract, observe, trace or divert attackers.
- **Reference monitor**: the part of the security kernel that controls access to objects.

## Secure email
Requirements: message confidentiality, message integrity, sender authentication, non-repudiation.
- **PGP**: confidentiality with **IDEA**; integrity, authentication and non-repudiation with an **RSA-encrypted MIC** (MD5 hash). Users exchange keys with each other directly; **no CA hierarchy needed**.
- **S/MIME**: like PGP but uses **hierarchically validated certificates** (usually X.509) for key exchange, so sender and receiver need not swap keys in advance if they share a trusted certifier. Supports DES, AES, RC2; built into many mail packages.
""",
    "demos": [],
    "quizzes": [
        Q("At which OSI layer are packets routed and given source and destination network addresses?",
          ["Data link (2)", "*Network (3)", "Transport (4)", "Session (5)"],
          "Layer 3 handles routing and breaks messages into same-sized packets with source and destination addresses."),
        Q("Which OSI layer adds the MAC addresses of your computer and your router and produces frames?",
          ["Physical (1)", "*Data link (2)", "Network (3)", "Transport (4)"],
          "In Week 9's email example, layer 2 adds source and destination MAC addresses and builds frames."),
        Q("In Week 9's email example, at which OSI layer do compression, character conversion and cryptography happen?",
          ["Application (7)", "*Presentation (6)", "Session (5)", "Transport (4)"],
          "Layer 6 standardizes data appearance: compression, character conversion and cryptography."),
        Q("Which layer provides end-to-end error detection and correction and flow control in the OSI model?",
          ["Network", "*Transport", "Data link", "Session"],
          "The transport layer (4) does flow control and end-to-end error detection and correction."),
        Q("Which list gives the four TCP/IP layers from Week 9?",
          ["Application, session, network, physical", "*Application, host-to-host transport, internet, physical", "Presentation, transport, network, link", "Application, host-to-host transport, network access, physical"],
          "TCP/IP is defined by protocols but can be shown as four layers: application, host-to-host (end-to-end) transport, internet and physical."),
        Q("Which statement about UDP is correct according to Week 9?",
          ["It is connection-oriented, with sequence numbers, acknowledgements and error correction", "*Connectionless, faster and smaller: 8 bytes of control information versus TCP's 24", "It uses 24 bytes of control information, the same as TCP", "SMTP and HTTP run over it because it is faster"],
          "UDP has no error checking or correction. SNMP, Syslog and Time use UDP; SMTP, HTTP, FTP and Telnet use TCP."),
        Q("Which port and service pair is correct?",
          ["23: SMTP", "25: HTTP", "*80: HTTP", "161: Telnet"],
          "23 Telnet, 25 SMTP, 80 HTTP, 161 SNMP."),
        Q("An attacker runs nmap against a company's address range to see which services respond. In Week 9 this is a:",
          ["Session hijack", "*Threat precursor: port scan", "Masquerade", "Blackhole attack"],
          "Port scanning is reconnaissance before an attack: it reveals services, OS and applications, and so known vulnerabilities."),
        Q("An attacker sends meaningless data to port 80 and uses the server's peculiar response to identify the exact web server version. This is:",
          ["Social engineering", "*OS and application fingerprinting", "Dumpster diving", "Traffic flow analysis"],
          "Each OS or application version has peculiarities that reveal its maker, name and version."),
        Q("What is the difference between impersonation and spoofing in Week 9?",
          ["*Impersonation foils authentication; spoofing poses as a valid entity without foiling it", "They are the same thing; the slides use the words interchangeably", "Spoofing always relies on stolen passwords, while impersonation never involves passwords at all", "Impersonation happens only on LANs; spoofing happens only on the Internet"],
          "The slide warns not to confuse them. Spoofing's three types are masquerading, session hijacking and MITM."),
        Q("An attacker registers BlueBank.com to imitate the real Blue-Bank.com and collects passwords from mistyping users. This is:",
          ["Session hijacking", "*Masquerading", "A SYN flood", "Traffic flow analysis"],
          "Masquerading: a host (set up by the attacker) pretends to be another."),
        Q("What distinguishes a man-in-the-middle attack from session hijacking?",
          ["MITM needs physical access to the network cable, while session hijacking can be done remotely", "*MITM is in the session from its start; hijacking takes over one already running", "Hijacking always swaps public keys; MITM never does", "There is no difference; they are two names for one attack"],
          "Week 9: MITM is similar to hijacking, but it participates from the start."),
        Q("In a SYN flood, what resource does the attacker exhaust?",
          ["The victim's outgoing bandwidth, by flooding it with SYN+ACK replies", "*The victim's SYN_RECV queue of half-open connections", "The DNS cache", "The routing table"],
          "The attacker sends many SYNs and never answers SYN+ACK, so the queue fills and legitimate connections can't be established."),
        Q("A compromised router advertises a false best path and then drops ALL packets sent to it. This is a:",
          ["Packet-dropping attack that drops some packets", "*Blackhole attack", "SYN flood", "Smurf attack"],
          "Dropping some packets is a packet-dropping attack; dropping all is a blackhole attack, a special case."),
        Q("What makes a DDoS different from a DoS in Week 9?",
          ["It always uses SYN floods, while an ordinary DoS can use any technique it likes", "*Many zombies, planted earlier with Trojans, attack the victim together", "It attacks only DNS servers instead of hosts", "It lasts only a few seconds, so it is hard to trace"],
          "Stage 1 plants Trojans to create zombies; stage 2 orders them to attack, often with different DoS techniques."),
        Q("An enemy cannot read military messages, but notices heavy traffic from one node and concludes it is headquarters. This threat is:",
          ["Misdelivery", "Exposure", "*Traffic flow analysis", "Noise"],
          "The mere existence and volume of messages can reveal something important."),
        Q("Where does LINK encryption happen, and what does it leave exposed?",
          ["At layer 7; the headers added by all the lower layers are left exposed on the wire", "*At layer 1 (or 2); data is plaintext inside every host, intermediate ones too", "At layer 4; nothing is exposed anywhere along the path", "At layer 3; only the IP addresses are encrypted"],
          "Link encryption protects data on the wire, but every host along the path decrypts it, so it is exposed at layers 2-7 inside hosts."),
        Q("Which is TRUE of end-to-end encryption?",
          ["It encrypts the headers added by lower layers, so routers can't read addresses", "*It encrypts only the user's data, so headers and trailers are exposed", "Every intermediate host must decrypt it", "It is invisible to applications"],
          "E2e encryption is done near the application (layer 7 or 6); lower-layer headers are added after encryption."),
        Q("The transmission lines AND the intermediate routers of a network are untrusted. Which is the better choice?",
          ["Link encryption", "*End-to-end encryption", "No encryption, use a firewall", "Parity checking"],
          "E2e keeps the message encrypted inside intermediate hosts. Link encryption suits a weak line with trustworthy hosts."),
        Q("In the Week 9 VPN scenario, what happens first?",
          ["The firewall sends the client an encryption key for the session", "*The client authenticates to the firewall", "The client and server exchange data", "The server sends its certificate"],
          "1: client authenticates to the firewall; 2: firewall replies with an encryption key; 3: client and server communicate through the encrypted tunnel."),
        Q("Which insecure remote-access utilities did SSH replace?",
          ["HTTP, FTP and SMTP", "*Telnet, rlogin and rsh", "DNS and SNMP", "IPsec and SSL"],
          "SSH provides an authenticated, encrypted channel to a shell, replacing Telnet, rlogin and rsh."),
        Q("In the SSL handshake, how does the client send the pre-master secret to the server?",
          ["In the clear", "*Encrypted under the server's public key", "Encrypted under the client's private key", "Hashed with MD5 only"],
          "Only the server's private key can recover it. Both sides then compute the master secret, which becomes the session key."),
        Q("Which does SSL provide, per Week 9?",
          ["Client authentication always, server authentication optionally, and an encrypted channel", "*Server authentication, optional client authentication, and an encrypted channel", "Only integrity, no encryption", "Authentication of every IP packet"],
          "The server is authenticated by its certificate; client authentication is optional."),
        Q("In SSL, who chooses the cipher and hash algorithm for the session?",
          ["The client, which picks one and tells the server which it must use", "*The server, choosing from the list the client sent", "The certificate authority", "They always use DES and MD5"],
          "The client lists what it supports; the server's reply names the algorithms it selected from that list."),
        Q("Which IPsec protocol provides authentication ONLY?",
          ["*AH (authentication header)", "ESP (encapsulated security payload)", "IKE", "SPI"],
          "AH authenticates the sender. ESP gives encryption only or encryption plus authentication."),
        Q("Why does a two-way IPsec conversation need two security associations?",
          ["One for TCP and one for UDP", "*An SA describes a one-way channel", "One for AH and one for ESP", "One per IP version"],
          "An SA is a set of security parameters for a secured one-way channel."),
        Q("Which is NOT listed as a component of an IPsec security association?",
          ["Encryption algorithm and mode", "SA lifespan", "Sensitivity level of the protected data", "*The user's login password"],
          "SA components: algorithm and mode, key, parameters such as the IV, authentication protocol and key, lifespan, address of the other end, sensitivity level."),
        Q("How does IKE establish a shared key for an IPsec security association?",
          ["The client picks a key and sends it in the clear", "*With a Diffie-Hellman exchange, then exchanging identities and certificates", "By RSA-encrypting the user's password and then using that password as the session key", "Using a pre-printed one-time pad shipped to both ends"],
          "IKE uses a key exchange based on Diffie-Hellman; certificates then authenticate the identities."),
        Q("Which layers does IPsec protect?",
          ["Only the physical layer", "*Everything above the IP layer, such as TCP and UDP, transparently", "Only the application layer, so every application must be modified to use it", "Only the data link layer"],
          "IPsec resides at the IP layer and protects the layers above it without modifying TCP or UDP."),
        Q("In IPsec tunnel mode (textbook background), what is protected?",
          ["Only the TCP payload; the original IP header is kept in the clear and is not authenticated", "*The whole original IP packet, wrapped inside a new packet with a new IP header", "Only the IP header", "Nothing; tunnel mode only routes"],
          "Tunnel mode encapsulates the whole original packet (used between VPN gateways). Transport mode protects the payload and keeps the original header."),
        Q("Which is a STRENGTH of Kerberos according to Week 9?",
          ["It needs no central server", "*Passwords are not sent over the network, and timestamps prevent replay", "It scales easily to many Kerberos servers, with no trust needed between them", "Password guessing is impossible"],
          "Strengths include no passwords over the network, protection against spoofing, limited ticket validity, replay prevention and mutual authentication. Password guessing still works, and it scales poorly."),
        Q("A packet-filtering firewall CANNOT:",
          ["Block all traffic coming from a given source IP address", "Block traffic to port 23", "*Allow some Telnet commands while blocking others", "Filter on destination address"],
          "Packet filters see only addresses and port numbers. Application proxies see the whole packet content and can filter individual commands."),
        Q("An external user Telnets to a protected host; a gateway asks for her ID and password, then logs in to the host on her behalf and relays messages. This gateway is:",
          ["A packet filter", "*An application proxy", "A personal firewall", "A honeypot"],
          "Application proxies act as mediators of application-level traffic and can examine all of it."),
        Q("Which problem is specific to signature-based IDSs?",
          ["They need a model of normal behaviour, which takes time to learn", "*They cannot detect attacks whose signature is unknown", "They never raise false alarms", "They can only run on hosts"],
          "Signature-based IDSs need a known (or very similar) signature; attackers can also pad attacks to break the signature. Anomaly-based IDSs address this."),
        Q("An IDS raises an alarm because a clerk logs in at 3 a.m. and downloads gigabytes, which she never does. This IDS is:",
          ["Signature-based", "*Anomaly-based (heuristic)", "A packet filter", "A honeypot"],
          "It compares behaviour with a model of acceptable behaviour and alarms on deviations."),
        Q("Which secure email system uses hierarchically validated X.509 certificates for key exchange?",
          ["PGP", "*S/MIME", "SSH", "Kerberos"],
          "S/MIME uses certificate hierarchies, so the parties need not exchange keys in advance. PGP has users exchange keys directly, with no CA hierarchy."),
        Q("In PGP, which algorithm provides message confidentiality according to Week 9?",
          ["DES", "AES", "*IDEA", "RC4"],
          "PGP uses IDEA for confidentiality and an RSA-encrypted MIC (MD5) for integrity, authentication and non-repudiation."),
        Q("Which architecture principle splits a database across 20 hosts so that 95% stays available if one host fails?",
          ["Segmentation", "Redundancy", "*Eliminating a single point of failure", "Link encryption"],
          "Week 9's example of avoiding a single point of failure without redundancy: 19/20 = 95% still available."),
    ],
}
