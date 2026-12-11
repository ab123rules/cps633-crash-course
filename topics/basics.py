from topics import Q

TOPIC = {
    "id": "basics",
    "title": "Security basics",
    "nav": "Security basics",
    "week": "Week 1",
    "exam": "Exam list: general questions, security principles, CIA, threats, controls",
    "summary": "The vocabulary every other question assumes: CIA, threats and their four categories, vulnerabilities, attacks, controls, risk, and the four principles of computer security.",
    "notes": r"""
## The core words (Week 1)
- **Vulnerability**: a weakness in a system that could be exploited to cause loss or harm.
- **Threat**: loss or harm that might befall a system.
- **Attack**: an action that exploits a vulnerability. Week 1 also calls it an intentional, malicious attempt to breach, damage, disrupt or gain unauthorized access.
- **Control**: something you put in place against a vulnerability, to prevent an attack and defend against a threat.
- **Identification** checks *who* a subject claims to be; **authentication** verifies that a principal, data or software is genuine; **authorization** grants access only to authorized principals; **accountability** is being able to name who did a past action.

TIP: One sentence ties them together: a threat is blocked by controlling a vulnerability, and an attack is what happens when someone exploits the vulnerability.

## Four categories of threat
| Threat | What happens | Property hit |
| Interception | An unauthorized party gains access to an asset (data at rest or in transit) | Confidentiality |
| Interruption | An asset becomes lost, unavailable or unusable | Availability |
| Modification | An unauthorized party changes, deletes or inserts data | Integrity |
| Fabrication | An unauthorized party creates and inserts false data or messages | Integrity (authenticity) |

!! Modification changes something that already exists; fabrication creates something new (a counterfeit message, a fake record). Both break integrity. Interruption is the only one aimed at availability.

The slides also add **repudiation of origin**: falsely denying that you sent or created something.

## CIA, plus three more
- **Confidentiality**: an asset is viewed or accessed only by authorized parties.
- **Integrity**: an asset is modified only by authorized parties (and in authorized ways).
- **Availability**: authorized parties can use the asset when they need it.

For a system to be secure you need all three. Because of networks, Week 1 adds:
- **Authentication**: confirming the identity of a sender.
- **Non-repudiation** (accountability): the sender cannot convincingly deny having sent something.
- **Auditability**: every action on an asset can be traced.

## Refining C, I and A
- Confidentiality fails when an unauthorized subject reads data, when an authorized subject uses that right to reach data it isn't authorized for, or when someone learns an *approximate* value (a salary range instead of the exact salary). Confidentiality is the best understood of the three.
- Integrity can mean precise and unmodified, modified only in acceptable ways, only by authorized people or processes, or consistent and usable.
- Availability means accessible in usable form, enough capacity, done in acceptable time (with a limit on waiting), and usable the way it was intended.

## Attacks on data, by property
| Attack | Hits |
| Disclosure | Confidentiality |
| Deception (unauthorized modification, wrong data) | Integrity |
| Disruption (denial of service) | Availability |
| Usurpation (unauthorized use of services) | Any of C, I or A |

## Where threats come from
- **Natural**: fire, flood, earthquake, power failure.
- **Human, benign**: honest mistakes, coding errors.
- **Human, malicious**: *random* (a worm infecting whatever it reaches) or *targeted / directed* (impersonating a trusted person, a social-engineering trick).
- Attacker types from the slides: amateurs, malicious insiders, script kiddies, crackers, organized crime, industrial espionage agents, government cyberwarriors, terrorists.
- **Adversary analysis** studies motivation, capabilities, tactics/techniques/procedures (TTPs) and the attack path from an entry point to a critical asset.

## Assets and risk
Assets are hardware, software and data. You give them values so you can prioritise, and the value can change over time. You can't stop every harm, so a **risk management** model weighs how serious a threat is against the cost of protecting against it.

- **Risk**: the expected loss from future harmful events.
- **Exposure factor (EF)**: the percentage of the asset's value lost in one attack.
- **SLE** (single loss expectancy) = EF x asset value.
- **ALE** (annual loss expectancy) = SLE x rate of occurrence per year (ARO).

TIP: Example: a $200,000 database, an attack would destroy 25% of its value, and it is expected twice a year. SLE = 0.25 x 200,000 = $50,000; ALE = 50,000 x 2 = $100,000 a year. A control costing more than that per year is hard to justify.

## Controls
Types of control in Week 1:
- **Technical**: cryptography, software/program controls (OS and network controls such as sandboxes, VMs, logs; independent programs such as virus scanners and IDSs; internal program controls; development controls such as input validation), hardware controls (smart cards, hardware keys, locks, tamper-resistant modules).
- **Physical**: walls, fences, locks, guards, cameras, backups.
- **Procedural** (administrative): policies, procedures, laws, guidelines, contracts, agreements.

The "categories of controls" cube has three dimensions: what the control **protects** (C, I or A), the **kind of threat** (human or natural, malicious or benign, directed or random) and the **control type** (physical, procedural, technical).

What a control can do to an attack:
| Strategy | Meaning |
| Prevent | Block the attack or close the vulnerability |
| Deter | Make the attack harder, not impossible |
| Deflect | Make another target more attractive |
| Detect | Notice it during or after the attack |
| Recover | Undo the effects |
| Mitigate | Make the impact less severe |
| Preempt | Scare the attacker away |

Multilevel defence (several controls in combination) is recommended.

## Encryption is the primary control
Cryptography uses mathematics to provide confidentiality and integrity or to authenticate entities. Week 1: encryption protects C by masking the data, I by preventing undetected changes, and can support A through encryption-based protocols.

## The four principles
- **Easiest penetration**: an intruder will use *any* available means, not necessarily the most obvious one or the one you defended best.
- **Adequate protection**: protect items to a degree that matches their value, and only until they lose it.
- **Effectiveness**: controls must be used, and used properly; efficient, easy to use, appropriate.
- **Weakest link**: security is no stronger than its weakest link (power supply, OS, or the human running the controls).

!! "Protect only until it loses its value" is adequate protection, not weakest link. "The attacker picks the unguarded door" is easiest penetration.

## Privacy words
- **Privacy**: you control information about you (who sees it, uses it, for what, and who they pass it to).
- **Anonymity**: hiding your identity.
- **Linkability**: an unauthorized party can tie separate actions to one principal.
""",
    "demos": [],
    "quizzes": [
        Q("Which pair is correctly matched?",
          ["Interruption: integrity", "*Interception: confidentiality", "Fabrication: availability", "Modification: confidentiality"],
          "Interception means an unauthorized party gains access, which breaks confidentiality. Interruption hits availability; modification and fabrication hit integrity."),
        Q("An attacker inserts fake transaction records into a bank's database. Which threat category is this?",
          ["Interception", "Interruption", "Modification", "*Fabrication"],
          "Creating and inserting new, counterfeit data is fabrication. Modification would be changing records that already exist."),
        Q("A construction crew cuts a fibre line and a web shop is unreachable for a day. Which property was lost, and what kind of threat source was it?",
          ["*Availability; a natural or non-malicious cause", "Availability; a malicious human targeting this particular shop", "Confidentiality; a random malicious human", "Availability; a malicious targeted human"],
          "The asset became unusable (interruption, so availability). An accidental cut is not malicious; Week 9 lists it as a non-malicious denial of service."),
        Q("Which statement best defines a vulnerability?",
          ["Loss or harm that might befall a system", "*A weakness in the system that could be exploited to cause loss or harm", "An action or event by an attacker that exploits a weakness to cause harm", "A measure that removes a weakness"],
          "That is the Week 1 definition. The first option is a threat, the third an attack, the fourth a control."),
        Q("A company stores a payroll file. An employee who may see only total salaries works out that the CEO earns 'more than $400k'. According to Week 1, has confidentiality failed?",
          ["No, because the exact value was not disclosed", "*Yes, learning an approximate value counts as a confidentiality failure", "No, because the employee is authorized to see totals, and a total is not a salary", "Only if the employee tells someone else"],
          "Week 1 lists learning an approximate value (a range or a lower bound) as one way confidentiality fails."),
        Q("Which of the following is NOT one of the three properties Week 1 adds to CIA because of networks?",
          ["Authentication", "Non-repudiation", "Auditability", "*Anonymity"],
          "The three additions are authentication, non-repudiation (accountability) and auditability. Anonymity is a privacy idea defined separately."),
        Q("A user denies sending an email that clearly came from her account. Which property would let the system prove she sent it?",
          ["Availability", "Confidentiality", "*Non-repudiation", "Anonymity"],
          "Non-repudiation means the sender cannot convincingly deny having sent something."),
        Q("An asset is worth $80,000. One successful attack would destroy 50% of its value, and the attack is expected 3 times a year. What is the ALE?",
          ["$40,000", "$80,000", "*$120,000", "$240,000"],
          "SLE = EF x value = 0.5 x 80,000 = 40,000. ALE = SLE x rate per year = 40,000 x 3 = 120,000."),
        Q("In Week 1's risk metrics, what is the exposure factor?",
          ["The number of attacks expected per year", "*The percentage of the asset's value lost in one attack", "The cost of the chosen control", "The probability that a given threat actually occurs in one year of operation"],
          "SLE = exposure factor x asset value, so the exposure factor is the fraction of value lost per incident."),
        Q("An attacker ignores the bank's hardened firewall and instead phones the help desk pretending to be a manager. Which principle does this illustrate?",
          ["Adequate protection", "*Easiest penetration", "Effectiveness", "Separation of duties"],
          "Easiest penetration: an intruder will use any available means, not the one you defended most."),
        Q("Military plans for an operation next week are protected with strong encryption; after the operation they are declassified and kept on an open server. Which principle justifies this?",
          ["Weakest link", "Easiest penetration", "*Adequate protection", "Effectiveness"],
          "Adequate protection: protect items to a degree consistent with their value, and only until they lose that value."),
        Q("A company installs strong door locks but staff prop the door open because swiping is slow. Which principle was violated?",
          ["Adequate protection", "*Effectiveness", "Easiest penetration", "Deflection"],
          "Effectiveness says controls must be used, and used properly, so they must be efficient, easy to use and appropriate."),
        Q("A server room has biometric locks, but the backup tapes sit in an unlocked closet down the hall. Which principle best describes the problem?",
          ["Adequate protection", "*Weakest link", "Effectiveness", "Preemption"],
          "Security is no stronger than its weakest link; the unlocked tapes undo the strong locks."),
        Q("Which of these is a procedural control?",
          ["A firewall rule set that blocks all inbound traffic except web requests", "A security camera", "*A company policy that passwords are changed every 90 days", "A smart card reader"],
          "Policies, procedures, laws, guidelines and contracts are procedural controls. The camera is physical; the firewall and smart card are technical (software and hardware)."),
        Q("Which of the following is a hardware control in Week 1's list?",
          ["A virus scanner", "Input validation", "*A tamper-resistant security module", "An acceptable-use policy"],
          "Hardware controls include smart cards, hardware keys, digital locks and tamper-resistant security modules. A virus scanner is a software control, input validation a development control, the policy procedural."),
        Q("A bank adds visible cameras and warning signs so a burglar picks the shop next door instead. Which control strategy is that?",
          ["Prevention", "Detection", "*Deflection", "Recovery"],
          "Deflection makes another target more attractive than yours."),
        Q("Which control strategy aims to make an attack harder, but not impossible?",
          ["Prevention", "*Deterrence", "Mitigation", "Preemption"],
          "Deterrence raises the effort; prevention blocks the attack or closes the vulnerability."),
        Q("Nightly backups let a company restore data after ransomware. Which strategy is that?",
          ["Deflection", "Deterrence", "*Recovery", "Preemption"],
          "Recovering from the effects of an attack is recovery. (Making the damage smaller as it happens is mitigation.)"),
        Q("The 'categories of controls' cube has three dimensions. Which is NOT one of them?",
          ["What the control protects (C, I, A)", "The kind of threat (human/natural, malicious/benign, directed/random)", "The control type (physical, procedural, technical)", "*The cost of the control"],
          "The three dimensions are protects, kind of threat and control type. Cost belongs to risk analysis, not to the cube."),
        Q("A worm spreads to every vulnerable host it can find online, without choosing victims. How do the slides classify this threat?",
          ["Natural", "Human, benign", "*Human, malicious, random", "Human, malicious, targeted"],
          "Week 1: a random malicious threat is a worm that infects any machine it can reach. Targeted threats pick a victim, for example impersonation."),
        Q("Which attack on data does Week 1 say can hit confidentiality, integrity OR availability?",
          ["Disclosure", "Deception", "Disruption", "*Usurpation"],
          "Usurpation (unauthorized use of services) can affect any of the three. Disclosure is C, deception is I, disruption is A."),
        Q("Week 1 says encryption is the primary control and can protect all three CIA properties. How does it support availability?",
          ["By making data unreadable", "By detecting changes", "*Through encryption-based protocols, where possible", "It cannot support availability; encryption only protects confidentiality and integrity"],
          "The slide: confidentiality by masking, integrity by preventing undetected changes, availability by using encryption-based protocols where possible."),
        Q("Which pair is correctly defined?",
          ["*Identification checks a claimed identity; authentication verifies it is genuine", "Authentication grants rights to a principal; authorization checks that its claimed identity is genuine", "Accountability hides identities; anonymity traces actions", "Authorization traces past actions to principals"],
          "Identification is the claim, authentication verifies it, authorization grants access, accountability traces actions back to principals."),
        Q("An online store lets advertisers tie a user's purchases on one site to her searches on another, without her consent. Which property is that about?",
          ["Anonymity", "*Linkability", "Availability", "Auditability"],
          "Linkability lets an unauthorized party connect separate actions to the same principal."),
        Q("A malicious insider copies customer records to a USB stick. Which threat category and CIA property are involved?",
          ["Fabrication; integrity", "*Interception; confidentiality", "Interruption; availability", "Modification; integrity"],
          "Unauthorized access to (and copying of) data at rest is interception, which breaks confidentiality."),
        Q("Week 1's basic risk model includes all of these steps EXCEPT:",
          ["Calculate the asset value", "Estimate the harm from possible threats", "Calculate the cost of protection", "*Eliminate every threat"],
          "The slides say it is impossible to overcome all harms; the model weighs threats against the cost of controls."),
    ],
}
