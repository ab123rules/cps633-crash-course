from topics import Q

TOPIC = {
    "id": "access",
    "title": "Access control and security policies",
    "nav": "Access control & policies",
    "week": "Week 2",
    "exam": "Exam list: security policies (Bell-LaPadula, Biba, Chinese Wall)",
    "summary": "Policies say what is allowed; mechanisms enforce it. Access matrices, ACLs and capabilities, DAC/MAC/RBAC/ORCON, and the three models the exam names: Bell-LaPadula, Biba and the Chinese Wall, plus Clark-Wilson.",
    "notes": r"""
## Security policy (Week 2)
A security policy covers all three properties: who may access information (**confidentiality policy**), the authorized ways to change it (**integrity policy**), and which services must be provided and at what quality (**availability policy**).

- **Informal**: a document stating the protection properties a system must have; "the set of laws, rules and practices regulating the processing of sensitive information and the use of resources".
- **Formal**: treat the system as a finite-state machine. The policy partitions its states into **authorized (secure)** and **unauthorized (nonsecure)** states. A **secure system** starts in an authorized state and can never enter an unauthorized one.

TIP: Week 2's example: states s1, s2 authorized, s3, s4 not. With an edge s1 to s3 the system is not secure, whatever state it starts in. Remove that edge and it is secure. What is secure under one policy may not be under another.

## Kinds of policy
| Policy | Protects mainly | Example |
| Military (governmental) | Confidentiality | Bell-LaPadula |
| Commercial | Integrity | Banks; Clark-Wilson |
| Confidentiality policy | Only confidentiality | BLP |
| Integrity policy | Only integrity | Biba, Clark-Wilson |
| Hybrid | Both | Chinese Wall |

Integrity policies use **transactions**: start in a consistent state, run actions that cannot be interrupted, and either finish in a consistent state or roll back.

## Policies, mechanisms, reference monitor
- **Policy**: what is allowed. **Mechanism**: how the policy is enforced. Both rest on trust that some assumptions hold.
- Access control enforces the policy by keeping the system's actual states inside the authorized ones.
- The **reference monitor** is consulted every time a subject references an object; it checks the authorization database. Around it: authentication first, a security administrator maintaining the authorization database, and an **auditing** function that records accesses.
- Elements: **subject** (process acting for a user; classes owner, group, world), **object** (files, directories, memory segments, mailboxes; even processes), **access right** (read, write, execute, delete, create, search, own, transfer).

## Types of access control
| Type | Who decides | Key idea |
| DAC (discretionary) | The owner / user | Based on the requester's identity; a user can pass rights to others |
| MAC (mandatory) | The system | Security labels on subjects (clearance) and objects (classification); users cannot change them or pass rights on |
| RBAC (role-based) | Roles | Rights go to roles, users get roles; users to roles and roles to resources are both many-to-many |
| ORCON (originator controlled) | The creator | The originator, not the owner, controls who may access |

They are not mutually exclusive: a system can use several at once.

## The access matrix and how to store it
Rows are subjects, columns are objects, each cell lists rights. Real matrices are sparse, so:
- **ACL** (access control list): store each **column** with its object. Easy to answer "who can access this file?" May have default (public) entries. UNIX and Windows use ACLs.
- **Capability** (capability ticket): store each **row** with its subject. Easy to answer "what can this user access?", hard to answer "who can access this file?". Users may pass tickets on, so tickets can spread around the system (a security problem).
- **Authorization table**: one row per (subject, right, object) triple; not sparse, sortable by subject or object, common in relational DBMSs.
- **Protection domains** (groups, roles) keep ACLs and capability lists from growing too large.

!! Column = ACL (attached to the object). Row = capability (held by the subject). Swapping them is the classic wrong answer.

## Windows NT ACL rule (Week 2)
When a user accesses a file, NT checks the ACL:
1. If neither the user nor any group the user is in is listed, access is **denied**.
2. Otherwise, if **any** entry that applies denies access, access is **denied**.
3. Otherwise the user gets the **union** of the rights from every matching entry.

TIP: Week 2's example: ACL(e:stuff) = {(staff, add), (Quentin, change), (students, no access)}. Quentin is in both students and staff. The students entry denies access, and a deny wins, so Quentin cannot delete e:stuffexams.

## UNIX permissions
Three kinds of user (u owner, g group, o others) times three rights (r, w, x; for a directory x means search). `-rwx--x--x` means the owner has everything; group and others may only execute. A leading `d` marks a directory.

## Bell-LaPadula (BLP): confidentiality, MAC
Bell and LaPadula, early 1970s. Levels in a linear order: Top Secret > Secret > Confidential > Unclassified. A subject has a **clearance** L(s); an object has a **classification** L(o).

- **Simple security property (no read up)**: s can read o only if L(o) <= L(s) and s has read permission. Information flows from L(o) up to L(s).
- ***-property (no write down)**: s can write o only if L(s) <= L(o) and s has write permission. Information flows from L(s) up to L(o).
- Slogan: **read down, write up**.
- **Categories**: a level plus a set of categories is a compartment (L, C). (L, C) **dominates** (L', C') when L' <= L **and** C' is a subset of C. With categories, read needs subject dom object; write needs object dom subject.
- **Basic security theorem**: if the system starts in a secure state and every transition satisfies the simple security property and the *-property, every reachable state is secure.

!! A Secret subject *may* write to a Top Secret file under BLP (write up is allowed; it can't read it back). It may not write to a Confidential file, because that could leak Secret data downward.

## Biba: integrity (the dual of BLP)
Integrity levels, not security levels: the higher the level, the more you trust the data.
1. s can **read** o iff i(s) <= i(o): **no read down** (don't let low-integrity data contaminate you).
2. s can **write** o iff i(o) <= i(s): **no write up** (don't contaminate more trusted data).
3. s1 can **execute** s2 iff i(s2) <= i(s1).

Slogan: **read up, write down**. Week 2's real example is Windows Vista **Mandatory Integrity Control** with levels Low, Medium, High and System: if the subject's level is greater than or equal to the object's, it may write to or delete the object (write down); otherwise it can only read, and only if the ACL allows (read up).

## Clark-Wilson: commercial integrity
David Clark and David Wilson, 1987. Built on accounting practice, **no security levels**. Integrity is a set of constraints (bank: today's deposits D + yesterday's balance YB - withdrawals W = today's balance TB).
- **CDI** constrained data items (subject to integrity controls; account balances) and **UDI** unconstrained data items. All data D = CDI union UDI, and they don't overlap.
- **IVP** integrity verification procedures check that CDIs meet the constraints (checking that accounts balance).
- **TP** transformation procedures move the system from one valid state to another (deposit, withdraw). These are **well-formed transactions**.
- Rules: (1) IVPs must exist to validate every CDI; (2) applying a TP to a CDI must keep it valid; (3) a CDI can only be changed by a TP; (4) subjects can only start certain TPs on certain CDIs, recorded as triples (subject, TP, CDI); (5) the triples must enforce **separation of duty**; (6) certain special TPs may take UDIs as input and produce CDIs.

## Chinese Wall (Brewer and Nash): hybrid, conflict of interest
Prevents conflicts of interest by restricting access *dynamically*, based on what a subject has already seen. Combines confidentiality and integrity.
- **Object**: one item of data. **Company dataset (CD)**: all objects of one company. **Conflict of interest (COI) class**: CDs of competing companies (all the banks, all the oil companies).
- **CW-simple security (read)**: S can read O if O is in a CD that S has already accessed, **or** O's COI class contains nothing S has read, **or** O is sanitized data.
- **CW-*-property (write)**: S can write O only if S can read O **and** S cannot read unsanitized data from any other company dataset. Week 2's example: without it, an analyst who read Oil Company A could write A's secrets into Retail Company Y's files, and a rival with access to Y and Oil Company B would see them.

!! Two banks in the same COI class: once you read Bank P, Bank Q is closed to you, but you can still read an oil company. The wall depends on history, which is what makes it different from BLP's fixed labels.

## Worked example: corporate policy (Week 2)
ACME's goals (keep plans secret on a need-to-know basis; customer data only for those filling orders, statistics for analysts; releases need officials' and lawyers' consent) lead to data classes (highly confidential legal/patent, proprietary R&D, restricted customer data, anonymized statistics, public), user classes (officers and lawyers, developers, operations and sales, analysts, partners and public), and an access matrix with subjects in rows and objects in columns.
""",
    "demos": ["blp", "cw"],
    "quizzes": [
        Q("Under Bell-LaPadula, a subject cleared for Secret wants to READ a Confidential report (no categories). What happens?",
          ["*Allowed: reading down is permitted", "Denied: no read down", "Denied: the *-property forbids it", "Allowed only if the object's owner agrees, as in DAC"],
          "Simple security property: read only if L(o) <= L(s). Confidential <= Secret, so the read is allowed."),
        Q("Under Bell-LaPadula, a Secret subject wants to WRITE to a Confidential file. What happens?",
          ["Allowed: writing down is permitted", "*Denied: the *-property forbids writing down", "Allowed: the simple security property only covers reads", "Denied: no write up"],
          "The *-property allows writing only to objects at the subject's level or higher, so Secret data cannot leak into a Confidential file."),
        Q("Under Bell-LaPadula, a Confidential subject writes to a Top Secret file. Which statement is correct?",
          ["Denied, because the subject is not cleared to read the file, so it may not write it either", "*Allowed, because writing up does not leak information downward", "Denied by the simple security property", "Allowed only for Top Secret subjects"],
          "Write up is allowed by the *-property (L(s) <= L(o)). The subject still cannot read the file back."),
        Q("A subject has clearance (Secret, {Nuclear, Crypto}). Which object can it READ under BLP?",
          ["(Top Secret, {Nuclear})", "(Secret, {Nuclear, NATO})", "*(Confidential, {Crypto})", "(Secret, {Nuclear, Crypto, NATO})"],
          "Reading needs subject dom object: object level <= Secret AND object categories a subset of {Nuclear, Crypto}. Only (Confidential, {Crypto}) satisfies both."),
        Q("A subject at (Top Secret, {Nuclear}) asks to read an object at (Secret, {Crypto}). Under BLP with categories:",
          ["Allowed, because Top Secret is higher than Secret", "*Denied, because {Crypto} is not a subset of {Nuclear}", "Allowed, because categories are only compared for writes, never for reads", "Denied, because the *-property forbids it"],
          "Dominance needs both the level and the category condition. The subject lacks the Crypto category, so it does not dominate the object."),
        Q("A subject at (Secret, {Crypto}) wants to WRITE an object at (Top Secret, {Crypto, NATO}). Under BLP with categories:",
          ["*Allowed: the object dominates the subject", "Denied: the subject lacks NATO", "Denied: no write up", "Allowed only if the subject can also read it"],
          "For a write the object must dominate the subject: Secret <= Top Secret and {Crypto} is a subset of {Crypto, NATO}. Allowed."),
        Q("Which statement is the BLP basic security theorem?",
          ["Every subject must have a clearance at least as high as the classification of every object in the system", "*A system that starts secure and only makes transitions obeying both properties stays secure", "Integrity levels must never be confused with security levels", "No subject may read and write the same object"],
          "That is the theorem on the Week 2 BLP slide."),
        Q("Under the Biba model from Week 2, when may subject s READ object o?",
          ["iff i(o) <= i(s)", "*iff i(s) <= i(o)", "iff i(s) = i(o)", "always, reads never harm integrity"],
          "Biba: s reads o iff i(s) <= i(o). A subject must not read less-trusted (lower-integrity) data: no read down."),
        Q("A High-integrity process wants to write to a Low-integrity log file under Biba. What happens?",
          ["*Allowed: writing down cannot corrupt more trusted data", "Denied: Biba forbids any subject from writing below its own level", "Denied: the write would need a read up first, which Biba forbids", "Allowed only after an IVP confirms the object is valid"],
          "Biba write rule: s writes o iff i(o) <= i(s). Low <= High, so writing down is allowed."),
        Q("Which slogan pair is correct?",
          ["BLP: read up, write down. Biba: read down, write up.", "*BLP: read down, write up. Biba: read up, write down.", "BLP and Biba both: read down, write up.", "BLP: no read down. Biba: no read up."],
          "BLP protects confidentiality (no read up, no write down). Biba is its integrity dual (no read down, no write up)."),
        Q("In Windows Vista Mandatory Integrity Control, a Medium-integrity process tries to modify a High-integrity object. According to Week 2:",
          ["It may write, because Medium is close to High", "*It cannot write or delete; it may only read, if the ACL allows", "It may delete but not write", "It is always denied, even for reads, because Medium is below High"],
          "If the subject's level is not greater than or equal to the object's, it can only read the object (read up), and only if the ACL allows."),
        Q("Which model has NO security levels and relies on well-formed transactions and separation of duty?",
          ["Bell-LaPadula", "Biba", "*Clark-Wilson", "Chinese Wall"],
          "Clark-Wilson (1987) targets commercial integrity using CDIs, UDIs, IVPs and TPs, with no levels."),
        Q("In Clark-Wilson, checking that all bank accounts balance at the end of the day is an example of a:",
          ["TP (transformation procedure) run at the end of each day", "*IVP (integrity verification procedure)", "UDI (unconstrained data item)", "CW-triple"],
          "IVPs test that CDIs conform to the integrity constraints. Deposits and withdrawals are TPs; balances are CDIs."),
        Q("Which is NOT one of the Clark-Wilson rules on the Week 2 slides?",
          ["A CDI can only be changed by a TP", "CW-triples must enforce separation of duty", "Certain special TPs on UDIs can produce CDIs", "*A subject may never read a CDI at a lower level"],
          "Clark-Wilson has no levels, so the last option is not a rule. The other three are rules 3, 5 and 6."),
        Q("An analyst at a consulting firm has read files from Bank P. In the Chinese Wall model (Banks are one COI class, Oil companies another), which request is DENIED?",
          ["Reading more files from Bank P", "Reading files from Oil Company A", "*Reading files from Bank Q", "Reading sanitized, public data about Bank Q"],
          "Bank Q is in the same COI class as Bank P and is a different company dataset, so the CW-simple security condition blocks it."),
        Q("Ann has read Oil Company A and Retail Company Y. Can she WRITE to Retail Company Y's dataset under the CW-*-property?",
          ["Yes, she has already read Y", "*No: she can read Oil A's unsanitized data and could leak it into Y", "Yes, because Oil and Retail are different conflict-of-interest classes", "No, nobody may write in the Chinese Wall model"],
          "This is Week 2's example scenario: writing to Y could carry A's secrets to a competitor of A who reads Y. The CW-*-property denies it."),
        Q("Which statement about the Chinese Wall model is TRUE?",
          ["Access rights are fixed when a subject is created and never change afterwards", "*Access decisions depend on what the subject has already accessed", "It only protects confidentiality", "Sanitized data can never be read"],
          "The wall is dynamic: history decides. It is a hybrid of confidentiality and integrity, and sanitized data can always be read."),
        Q("Storing each COLUMN of the access matrix with its object gives:",
          ["Capability lists", "*Access control lists", "An authorization table", "Protection domains"],
          "Columns are per object, so storing them with the object gives ACLs. Rows stored with subjects are capabilities."),
        Q("Which question is EASY to answer with capabilities but HARD with ACLs?",
          ["Who can read file F?", "*Which objects can user U access?", "Does file F have a default entry?", "Which users own file F?"],
          "A capability list is stored with the subject, so a user's full set of rights is in one place. Finding everyone who can access one file means searching every subject's list."),
        Q("Which is a weakness of capability tickets mentioned in Week 2?",
          ["They cannot express the own right", "*Users may pass them on, so tickets spread around the system", "They must be stored with every object, which makes the ACLs too large", "They require MAC labels"],
          "Each user may hold many tickets and may be allowed to give them to others; dispersed tickets are a major security problem."),
        Q("In a system where the creator of a document, not its current owner, controls who may read copies of it, the access control type is:",
          ["DAC", "MAC", "RBAC", "*ORCON"],
          "Originator Controlled Access Control: the originator controls access, and the owner does not."),
        Q("A hospital gives rights to 'nurse', 'doctor' and 'billing clerk', then assigns staff to those. This is:",
          ["DAC", "MAC", "*RBAC", "ORCON"],
          "Role-based access control assigns access rights to roles and users to roles (both many-to-many)."),
        Q("Which feature distinguishes MAC from DAC?",
          ["MAC uses an access matrix", "*Under MAC, users cannot change security labels or pass their rights to others", "MAC is based on the identity of the requester and on rules the owner sets for each object", "MAC lets owners grant access"],
          "In MAC the system compares labels and individuals cannot alter access. DAC lets an entity give other entities access."),
        Q("ACL(D) = {(staff, add), (Quentin, change), (students, no access)} on Windows NT. Regina is in staff only. What rights does she get on D?",
          ["None: she isn't listed by name", "Change", "*Add", "Add and change"],
          "Regina matches only the staff entry, nothing denies her, so she gets the union of matching entries: add."),
        Q("Using the same NT ACL, Paul is in the group students only. What can he do in D?",
          ["Add files", "Change files", "*Nothing: the students entry denies access", "Read only, the default right"],
          "The only matching entry is 'no access', and NT denies access when any applicable entry denies it."),
        Q("A file shows `-rwxr-x---` with owner alice and group staff. What can bob, who is in staff, do?",
          ["Read, write and execute", "*Read and execute", "Execute only", "Nothing"],
          "The middle triple (r-x) applies to group members: read and execute, no write."),
        Q("Formally, a security policy:",
          ["Lists every user's password", "*Partitions the system's states into authorized and unauthorized states", "Must always be written in a formal language", "Is the same thing as an access control mechanism"],
          "Week 2: a policy partitions states into secure and nonsecure ones. The policy says what; the mechanism enforces it."),
        Q("A system has authorized states {s1, s2} and unauthorized states {s3, s4}. Transitions are s1->s2, s2->s1, s2->s3, s3->s4. Is the system secure?",
          ["Yes, because it starts in s1", "*No, because an authorized state can move to an unauthorized one", "Yes, because s4 cannot reach s1", "Cannot be decided without the users"],
          "A secure system can never enter an unauthorized state from an authorized one. s2->s3 breaks that."),
        Q("Which policy type mainly protects integrity, as in banks?",
          ["Military", "*Commercial", "Confidentiality", "ORCON"],
          "Week 2: military (governmental) policy protects confidentiality; commercial policy protects integrity."),
        Q("Which component in the Week 2 access control picture records who accessed which resources?",
          ["The reference monitor", "The authorization database", "*The auditing function", "The security administrator"],
          "The auditing function monitors and keeps track of user accesses. The reference monitor decides; the administrator maintains the database."),
    ],
}
