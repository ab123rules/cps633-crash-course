from topics import Q

TOPIC = {
    "id": "program",
    "title": "Program security, malicious code, covert channels and web attacks",
    "nav": "Program security & malware",
    "week": "Week 7 (web attacks: Week 9)",
    "exam": "Exam list: program security, viruses, malicious codes and their use, covert channels, web attacks",
    "summary": "Fault, failure and flaw; buffer overflows, incomplete mediation and TOCTTOU; every kind of malicious code and where viruses hide; covert storage and timing channels and how to find them; web site attacks; and the controls that make programs safer.",
    "notes": r"""
## Words first (Week 7)
- A program is secure if we trust it to enforce C, I and A. What counts as secure depends on who you ask (user, programmer, manager).
- **Bug**: a mistake in interpreting a requirement, a syntax error, or an unknown cause of a crash. **Flaw**: a problem that affects security (C, I or A).
- **Fault**: the mistake "behind the scenes" (in code, data, specification, process). It is the **inside**, programmer's view. Faults are **permanent** or **transient** (much harder to diagnose).
- **Failure**: something actually goes wrong, a deviation from the *desired* behaviour (not necessarily the specified one). The **outside**, user's view. A buffer overflow fault causes a crash, which is the failure.
- **Penetrate and patch**: find faults (often by trying to cause failures), fix them with small patches. Microsoft's Patch Tuesday is the known example. Patches can introduce new faults, and there is no technique that eliminates all flaws.

## Kinds of flaw
- By genesis: **intentional malicious** (inserted to attack; **targeted** if aimed at one system), **intentional non-malicious** (features that work as designed but can be abused), and **unintentional** errors, which cause most flaws.
- Categories: **validation** error (incomplete or inconsistent input checks), **domain** error (a value used outside its domain), **serialization and aliasing** (program flow order; changing one variable has an unexpected effect elsewhere), inadequate **identification/authentication**, **boundary condition** violation.

## Non-malicious program errors
- **Buffer overflow**: data is written past the end of a finite buffer. `gets(buffer)` and `strcpy(buffer, argv[1])` don't check the length. With `char sample[10]`, `sample[10] = 'B'` goes out of bounds (valid subscripts are 0-9). Where the B lands decides the damage: user data, user code, OS data or OS code. If attacker code lands in the OS area it can run with OS privileges and take over. The most commonly exploited flaw; also used against web servers with a long string.
- **Incomplete mediation**: the program accepts unchecked data. The classic: a URL carrying `price=10 ... total=205` is edited to `price=1 ... total=25`, and the server trusts it. Fixes: don't let the client return a value the server can recompute (the total), use drop-down lists, stop direct editing, **check every value on the server**.
- **Client-side mediation**: JavaScript checks on the form are convenient but the client controls them. Hidden fields (`unitprice=111.00`) can be edited before submitting.
- **TOCTTOU** (time-of-check to time-of-use), also called a **serialization or synchronization** flaw: "bait and switch" between the access check and the use. The mediator checks access to my_file while the user changes the request to your_file. Prevent it by not exposing critical parameters during any loss of control and by **serial integrity** (no interruption during validation).
- **Undocumented access point** (backdoor, trapdoor): a test entry point left in production code. Needs rigorous code review.
- **Off-by-one**: loop end miscalculated (`i <= n` versus `i < n`; A[0..n] has n + 1 elements).
- **Integer overflow**: a value exceeds the fixed storage size and affects adjacent data.
- **Unterminated null-terminated string**: part of a string is overwritten so it's read as longer than it is.
- **Race condition**: two processes compete in the same time interval and the order decides the result (an integrity failure, hard to find).
- Also: unsafe libraries and utilities.

## Malicious code (malware, rogue programs)
Runs with the **user's authority**, so it can do anything the user's programs can, without permission or knowledge.

| Type | Defining trait |
| Trojan horse | Looks useful, has a hidden malicious function; may abuse the legitimate rights of whoever runs it |
| Virus | Hidden, self-replicating code that **attaches to a host program**; cannot run by itself, needs the host to run |
| Worm | Runs **independently** and spreads complete copies of itself over a network, consuming resources |
| Bacterium | A virus that does not attach to a specific file |
| Logic bomb | Activates when a condition is met |
| Time bomb | Activates at a set time |
| Rabbit | Virus or worm that replicates without limit to exhaust resources |
| Trapdoor / backdoor | Hidden entry point that bypasses normal security |

!! Virus versus worm: a virus needs a host program to run; a worm is a standalone program that propagates across the network.

## How viruses attach and hide
- **Appended**: code inserted before the first program instruction; runs whenever the program runs.
- **Surrounding**: runs before and after the program, intercepting its input and output.
- **Integrated**: spreads inside the program code. **Replacement**: replaces the whole program.
- **Document virus** (macros in .doc, .xls, .ppt): currently the most common. Email attachments are a key spreading route.
- **Polymorphic**: changes its appearance unpredictably. **Encrypting**: encrypts its own code with a different random key each time; has three parts: the decryption key, the encrypted virus code, and the **unencrypted** decryption routine.
- Goals of a "perfect" virus: hard to detect, hard to destroy, spreads widely, can reinfect, easy to create, machine and OS independent.
- Hiding places: the **boot sector** (best, because it gains control before detection tools load), memory-resident (TSR) programs, application programs with macros, libraries, other shared programs (compilers, loaders, debuggers, even virus control programs).
- **Virus signature**: storage, execution and distribution patterns. Scanners match signatures and use file checksums; their signature database must be kept up to date.
- Prevention: trustworthy commercial software (no guarantee), test new software on isolated machines, open only safe attachments, keep a recoverable system image and backups, scan daily, update daily.

## Targeted malicious code
- **Trapdoors** come from left-over test stubs, drivers and debugging code, poor error checking, and undefined opcodes. Not all are bad (some are left for maintenance).
- **Salami attack**: shave tiny amounts (fractions of a cent of interest) from many accounts into the attacker's; nobody notices each slice.
- **Privilege escalation**: code launched by a low-privilege user runs with higher privileges.
- **Man-in-the-middle**: malicious code inserts itself between two programs.

## Covert channels
A program with a built-in **Trojan horse** leaks protected data to a **spy** through a path not meant for communication, alongside legitimate output.
- **Storage channel**: information conveyed by the presence or absence of an object in storage. **File-lock example**: the Trojan locks a file during a time interval to send 1 and leaves it unlocked to send 0; the spy tries to lock the file in the same interval and reads the bit from whether it succeeds. They need a common time source.
- **Timing channel**: information conveyed by the speed at which things happen.
- Other attributes: implicit (which control path), termination, probability, resource exhaustion, power. In practice storage and timing channels are used most.
- Finding them is hard. **Shared resource matrix**: rows are resources, columns processes, R = observe, M = modify. Look for the pattern where Pi can read (R) a resource and modify (M) a shared resource that Pk can read: Pk can then learn the resource through Pi. **Information flow method**: flow analysis of program syntax. `B := A` is an explicit flow; `IF C = 1 THEN B := A` is explicit from A to B and **implicit** from C to B.

## Web site attacks (Week 9)
Common because sites are visible, code is easy to view, and web servers have many vulnerabilities.
- **Buffer overflow**: feed far more data than expected.
- **Dot-dot attack**: `..` means the parent directory, so a URL with `/../../../winnt/system32/autoexec.nt` escapes the web root. Fixes: no editors, xterm, telnet or utilities on the web server; a fence confining the web server.
- **Exploiting application code errors**: editing URL parameters (incomplete mediation again).
- **Server-side include**: an `<!-#exec cmd=...->` directive runs commands on the server (telnet, chmod, sh, cat).
- **Active / mobile code** (code the server pushes to the client): **cookies** (data, not code, but can trigger unexpected transfers; usually encoded with the server's key), **scripts** (an attacker studies the browser-to-script interaction and handcrafts parameters), **Java applets** (JVM security manager, strong typing, **sandbox**; a **hostile applet** runs with the user's privileges), **ActiveX** (downloads objects of any type; if no handler exists, the client asks the server for one: a huge risk).
- **Scripted attacks** are written by experts and run by script kiddies; **complex attacks** combine several attack types.

## Controls for program security
- **Development controls**: modularity, **encapsulation** (isolating components), **information hiding**. Modules should be single-purpose, small, simple and independent, with **high cohesion** (every element belongs) and **low coupling** (little dependence on others).
- Techniques: **peer reviews** (review, **walk-through** where the developer leads, formal **inspection** with statistics), **hazard analysis** (what-if; HAZOP, FMEA, FTA), **testing** (unit, integration, function, performance, acceptance, installation, regression; **black-box** vs **white-box**), good design (fault tolerance, majority voting with 3 processors), risk prediction, **static analysis** (control flow, data flow, data structures, before the system runs), **configuration management** (controls changes during development and maintenance; changes are corrective, adaptive or preventive), proofs of program correctness.
- **OS controls**: trusted software (functional correctness, enforcement of integrity, limited privileges, appropriate confidence level); against untrusted programs, **mutual suspicion**, **confinement** (compartments) and an **audit log** (a forensic measure, not a protective one).
- **Administrative controls**: standards and guidelines for development, **security audits** (they also scare off programmers who'd plant trapdoors), **separation of duties** (independent testers, different developers for cooperating modules).
""",
    "demos": [],
    "quizzes": [
        Q("A user logs in to the library site and sees another person's account. In Week 7 terms, this is a:",
          ["Fault", "*Failure", "Bug report", "Trapdoor"],
          "A failure is what the user sees going wrong. The underlying mistake in the code is the fault."),
        Q("Which statement about faults is correct?",
          ["*Faults are the programmer's inside view; transient ones are harder to diagnose", "A fault is what the user observes going wrong, the outside view of the system's behaviour", "Every fault eventually causes a failure that users will see", "Transient faults are easier to diagnose than permanent ones"],
          "Week 7: fault = programmer/inside view; failure = user/outside view. A fault may exist without ever causing a failure."),
        Q("A C program declares `char buf[16]` and copies a user-supplied string with strcpy. What is the main risk?",
          ["Integer overflow: the string's length wraps around past the largest int", "*Buffer overflow: strcpy does not check that the string fits", "TOCTTOU: the string changes between check and use", "Off-by-one: the loop copies one character too few"],
          "gets and strcpy do not check lengths, so a long input writes past the buffer, possibly over code or OS data."),
        Q("Why is a buffer overflow into the OS code area especially dangerous?",
          ["It always crashes the machine", "*Attacker instructions placed there can run with OS privileges", "It deletes the attacker's own files and so destroys the evidence of the attack", "It only affects availability"],
          "If the overflow writes suitable instructions into OS code, the attacker gains OS-level privileges and can take control."),
        Q("A shopper edits `price=10&...&total=205` in an order URL to `price=1&...&total=25`, and the server charges $25. Which flaw is this?",
          ["Buffer overflow", "*Incomplete mediation", "Race condition", "Salami attack"],
          "The server accepts unchecked data from the client. It should recompute the total and validate inputs itself."),
        Q("Which is the BEST fix for the edited-URL price attack?",
          ["Use HTTPS", "Hide the URL from the address bar", "*Have the server recompute the total and validate every value it receives", "Add JavaScript checks in the browser so that edited values are never submitted to the server"],
          "Client-side checks and hidden fields are controlled by the client. Don't let the client return a sensitive result the server can recompute."),
        Q("A web form contains `<input type=\"hidden\" name=\"unitprice\" value=\"111.00\">`. What is the risk?",
          ["None, because hidden fields are encrypted by the browser before sending", "*The user can change the hidden value before submitting", "The field slows the page down", "It causes a buffer overflow"],
          "Hidden fields are client-side state; Week 7 asks what happens if the user changes unitprice to 50.00."),
        Q("A program checks that the user may open my_file, then the user swaps the request to your_file before the file is actually opened. This is:",
          ["*Time-of-check to time-of-use (TOCTTOU)", "Incomplete mediation", "Off-by-one", "A covert channel"],
          "TOCTTOU exploits the delay between checking access and using the result. Also called a serialization or synchronization flaw."),
        Q("How does Week 7 suggest preventing TOCTTOU?",
          ["Check access twice, once before and once after the use", "*Ensure serial integrity: no interruption or loss of control during validation", "Use longer, hard-to-guess file names for sensitive files", "Encrypt the file, so that a swapped request can only ever read the file's ciphertext"],
          "Keep critical parameters unexposed during any loss of control, and allow no interruption between check and use."),
        Q("Which malicious code runs independently and spreads complete copies of itself across a network?",
          ["Virus", "*Worm", "Trojan horse", "Logic bomb"],
          "A worm can run on its own and propagate over the network. A virus needs a host program to run."),
        Q("What distinguishes a virus from a worm in the Week 7 definitions?",
          ["A virus spreads only over networks, while a worm needs a host program", "*A virus attaches to a host program and cannot run by itself", "A worm attaches to documents", "A virus never replicates"],
          "A virus inserts a copy of itself into another program and needs that host to run; a worm is standalone."),
        Q("A payroll program deletes all records if its author's name disappears from the employee list. This is a:",
          ["Time bomb", "*Logic bomb", "Rabbit", "Worm"],
          "It triggers when a specific condition is met. A time bomb triggers at a specific time."),
        Q("Malicious code that replicates without limit purely to exhaust a computer's resources is a:",
          ["Bacterium", "*Rabbit", "Trapdoor", "Salami"],
          "A rabbit is a virus or worm that replicates without limit."),
        Q("A free 'PDF converter' works as advertised but also uploads the user's files to a remote server. It is a:",
          ["Worm", "*Trojan horse", "Rabbit", "Logic bomb"],
          "A Trojan horse has a useful visible function and a hidden malicious one."),
        Q("Which virus type runs both before and after the infected program, intercepting its input and output?",
          ["Appended virus", "*Surrounding virus", "Replacement virus", "Integrated virus"],
          "A surrounding virus surrounds the program; an appended virus inserts itself before the first instruction."),
        Q("An encrypting virus contains three parts. Which part must stay UNencrypted?",
          ["The virus object code", "The decryption key", "*The decryption routine", "The payload"],
          "The decryption routine has to run first to decrypt the rest, so it is stored in the clear (and can serve as a signature)."),
        Q("Why do the slides call the boot sector the best hiding place for a virus?",
          ["It is the largest area of the disk, so the virus can be big", "*The virus gains control early in boot, before detection tools are active", "It is always encrypted, so scanners can't read the virus", "Antivirus programs are not allowed by the OS to read or scan the boot sector at all"],
          "Code in the bootstrap sector runs before the OS and its virus scanners start."),
        Q("Which is NOT one of the patterns that make up a virus signature in Week 7?",
          ["Storage patterns", "Execution patterns", "Distribution patterns", "*Encryption patterns"],
          "A virus leaves a signature through how it is stored, how it executes and how it spreads."),
        Q("A bank programmer rounds every account's interest down by a fraction of a cent and moves the remainders into his own account. This is a:",
          ["Logic bomb", "*Salami attack", "Covert channel", "Privilege escalation"],
          "A salami attack merges many seemingly inconsequential slices into a large sum."),
        Q("A Trojan locks a shared file during a time slot to signal 1 and leaves it unlocked to signal 0, while a spy program tests the lock. This is:",
          ["*A storage covert channel", "A timing covert channel", "A TOCTTOU flaw", "A salami attack"],
          "The file-lock channel conveys information by the presence or absence of an object (the lock) in storage."),
        Q("A Trojan leaks data by making a computation take a long time for 1 and a short time for 0. This is a:",
          ["Storage covert channel", "*Timing covert channel", "Dot-dot attack", "Race condition"],
          "Timing channels convey information by varying the speed at which things happen."),
        Q("In the shared resource matrix method, what pattern signals a potential covert channel from resource Rn to process Pk?",
          ["Pk can modify Rn directly", "*Pi can read Rn and modify a resource Rm that Pk can read", "Two processes can both modify Rn, so one can overwrite the other's value", "No process reads Rn"],
          "Pk then learns Rn's value through Pi via the shared resource Rm. In the slide, Process 2 gets X via Process 1 and the file lock."),
        Q("In `IF C = 1 THEN B := A`, which flows does the information flow method identify?",
          ["Only an explicit flow from A to B, since C is never assigned to anything", "*An explicit flow from A to B and an implicit flow from C to B", "Only an implicit flow from A to B", "An explicit flow from B to C"],
          "B changes only if C = 1, so B reveals something about C (implicit), and A is copied to B (explicit)."),
        Q("A request for `/../../../winnt/system32/autoexec.nt` lets an attacker read a system file through a web server. This is a:",
          ["Buffer overflow", "*Dot-dot attack", "Server-side include attack", "Session hijack"],
          "'..' points to the parent directory, letting the request climb out of the web root."),
        Q("A web page contains `<!-#exec cmd=\"/usr/bin/telnet &\"->` and the server runs it. Which attack class is this?",
          ["Client-side mediation", "Dot-dot", "*Server-side include", "Cookie theft"],
          "Server-side include directives can execute arbitrary commands with the server's privileges."),
        Q("Which describes a hostile Java applet, per Week 9?",
          ["Code that can only ever run inside the JVM sandbox, so it is harmless whatever the user's privileges are", "*Unscreened downloaded code that runs with the invoking user's privileges and can harm the client", "A cookie that stores passwords", "A server-side script"],
          "The sandbox is meant to confine Java code, but flawed JVM implementations and unscreened applets can still cause harm."),
        Q("Which statement about cookies is correct according to Week 9?",
          ["Cookies are executable active code, like applets and scripts", "*A data object rather than active code, but it can cause unexpected data transfers", "Cookies run inside the Java sandbox, so they are harmless", "Cookies are always stored in plain text, so the client can read and change every value in them"],
          "Cookies are data files, typically encoded with the server's key so the client can't read them."),
        Q("A module where every element has a logical reason to be there, and which depends little on other modules, has:",
          ["Low cohesion, high coupling", "*High cohesion, low coupling", "High cohesion, high coupling", "Low cohesion, low coupling"],
          "Good modular design: high cohesion inside a component, low coupling between components."),
        Q("Testers who cannot see the source code and test only inputs and outputs are doing:",
          ["White-box testing", "*Black-box testing", "Static analysis", "A walk-through"],
          "Black-box testers can't examine the code; white-box (clear-box) testers can see inside."),
        Q("Why do the slides say an audit log is a forensic measure rather than a protective one?",
          ["It encrypts files after each access so they can't be read", "*It records who accessed what: useful after the fact, but it doesn't stop an attack", "It blocks an account after too many failed logins", "It replaces access control by checking each new request against the entries already in the log"],
          "Logs help find who broke the rules; they don't prevent the breach."),
        Q("Which administrative control has independent testers check code instead of the developer who wrote it?",
          ["Configuration management", "Mutual suspicion", "*Separation of duties", "Confinement"],
          "Separation of duties breaks sensitive tasks into pieces done by different people."),
        Q("A programmer left a debugging entry point in released code that skips the login check. It is a:",
          ["Worm", "*Trapdoor (backdoor)", "Salami", "Rabbit"],
          "An undocumented access point left from development or testing; rigorous code review is the control."),
        Q("A loop meant to visit A[0] through A[n-1] uses `i <= n`. Which error is this?",
          ["Integer overflow", "*Off-by-one", "TOCTTOU", "Unterminated string"],
          "The end condition is miscalculated by one, touching A[n], past the end of the data."),
    ],
}
