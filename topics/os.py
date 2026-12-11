from topics import Q

TOPIC = {
    "id": "os",
    "title": "Operating system security",
    "nav": "OS security",
    "week": "Week 8",
    "exam": "Exam list: operating system security",
    "summary": "What an OS protects and how: four kinds of separation, six levels of protection, memory protection from fences to paged segmentation, and basic file protection.",
    "notes": r"""
## What the OS is for (Week 8)
- Layers: hardware (CPU, memory, I/O), the **operating system** (controls and coordinates the hardware for the applications), application programs, users.
- Security goals: let multiple users share a computer securely (separation and sharing of processes, memory, files, devices), and operate securely across networks.
- Identification and authentication come first (Week 2); Week 8 focuses on memory and file protection.

## History of protection
1. **No system software**: one user, full control, scheduled exclusive time.
2. **Executive**: helped a single user with preparation and clean-up; entirely passive.
3. **Monitor**: supported **multiprogramming** (several users), actively controlled resources, and refused service that broke policy. Only with multiprogramming did one user need protecting from another.

## Objects the OS protects
CPU, memory, I/O devices (sharable disks and serially reusable printers), sharable programs and subroutines, networks, sharable data, and the OS itself. Many protection mechanisms are supported by hardware. Sharing should be flexible: which part, which actions (read but not write, view but not print), aggregate only, for how long.

## Separation: the basis of OS security
| Kind | Idea |
| Physical | Different processes use different physical objects (easy, but expensive and inefficient) |
| Temporal | Processes with different security needs run at different times |
| Logical | Each process has the illusion it is the only one (the OS keeps them apart) |
| Cryptographic | Processes hide their data and computation from others by encryption |

Week 8 orderings:
- Strength of security (least to most): **logical, temporal, physical**.
- Complexity of implementation (least to most): **physical, temporal, logical, cryptographic**.
- Resource utilization: **poor** for physical and temporal, **good** for logical and cryptographic.

## Six levels of protection
In order of increasing complexity and fineness of protection:
1. **No protection**
2. **Isolation**: concurrent processes are hidden from each other.
3. **Full sharing or no sharing**: the owner declares an object public or private.
4. **Sharing via access limitation**: each user's access to each object is checked against access rights.
5. **Sharing by capabilities**: dynamic access rights that can change with the owner, subject, context or object.
6. **Limited object use**: limits use, not just access (view a document but not copy it; see statistics but not records).

The **three dimensions of protection** are the protected objects, the security methods, and the protection levels.

## Granularity of data protection
Bit, byte, element/word, field, record, file, volume. Coarser is easier to implement; if the OS can't control access at the right level (no field-level control), it must grant more data than necessary (the whole record).

## Developing a secure OS
Analyze the system, choose a security policy, choose a security model, choose an implementation method, make a design, verify the design, implement it, verify the implementation, with feedback loops between every step.

## Memory and address protection
Memory protection is part of translating virtual to physical addresses; the **MMU** raises an exception on a bad address, and the OS maintains the MMU's tables.
- **Fence**: an address n separating the OS from user programs; user instructions can't touch the OS side. **Fixed** fence (wastes space if the OS is smaller) or **variable** fence (a fence register).
- **Relocation**: programs are written as if starting at address 0; on loading, a **relocation factor** (the program's start address) is added to every address. The fence register can serve for relocation.
- **Base/bounds registers**: the base register is a variable fence (lower limit, added to every address); the bounds register is the upper limit, and every address is checked against it. Two pairs (one for instructions, one for data) protect a user's code from the user's own data addressing errors.
- **Tagged architecture**: listed in Week 8 (each memory word carries extra tag bits saying how it may be accessed).
- **Segmentation**: the program is divided into logical pieces (code, data) with **different access rights**; an address is **<segment name, offset>**.
- **Paging**: the program is divided into **equal-sized pages**, memory into equal **page frames**; an address is **<page, offset>**. Same size means fragmentation is not a problem.
- **Paged segmentation**: the programmer defines segments, which are broken into pages automatically. Paging gives efficiency and no fragmentation; segmentation gives logical protection (items with similar protection needs share a segment).

!! Segments are logical units of different sizes, good for protection. Pages are equal-sized and invisible to the programmer, good for efficiency. Mixing them up is a common wrong answer.

## File protection
- **All-none protection** (early IBM OS): files were public (anyone who knew the name) or password-protected. Problems: no trust for public files in large systems, hard to limit access to trusted users, and a human password response for every protected file access.
- **Group protection**: users form groups with a common relationship; in Unix each file has user, group and others rights (`u+r+w+x, g+r+w-x, o+r-w-x`). A user belongs to only one group. Easy to implement: the OS knows the user ID and group ID at login, and the directory stores the owner's user ID and group ID for each file.
- Further forms listed: single permissions per file, and per-object and per-user protection (ACLs, capabilities, Week 2).

## Trusted OS links (Weeks 7 and 9)
- Trusted OS code has functional correctness, enforcement of integrity, limited privileges, and an appropriate confidence level.
- The **security kernel** provides security mechanisms for the whole OS; the **reference monitor** is the part of it that controls access to objects (every reference).
""",
    "demos": [],
    "quizzes": [
        Q("Which kind of separation runs processes with different security requirements at different times?",
          ["Physical", "*Temporal", "Logical", "Cryptographic"],
          "Temporal separation separates in time; physical uses different hardware; logical gives each process the illusion of being alone."),
        Q("Processes conceal their data and computation from other processes by encrypting them. This is:",
          ["Logical separation enforced by the OS", "Temporal separation", "*Cryptographic separation", "Physical separation"],
          "Cryptographic separation hides data and computation through encryption."),
        Q("According to Week 8, which kind of separation gives the STRONGEST security (among logical, temporal and physical)?",
          ["Logical", "Temporal", "*Physical", "They are equal"],
          "From least to most secure: logical, temporal, physical."),
        Q("Which two kinds of separation give GOOD resource utilization, according to Week 8?",
          ["Physical and temporal", "*Logical and cryptographic", "Physical and logical", "Temporal and cryptographic"],
          "Physical and temporal separation leave resources idle; logical and cryptographic let processes share hardware."),
        Q("Which is the MOST complex kind of separation to implement, per Week 8?",
          ["Physical", "Temporal", "Logical", "*Cryptographic"],
          "Complexity from least to most: physical, temporal, logical, cryptographic."),
        Q("A user can view a statistical summary of salary data but cannot see individual records. Which level of protection is this?",
          ["Isolation", "Full sharing or no sharing", "Sharing via access limitation", "*Limited object use"],
          "Limited object use restricts how an object is used, not just whether it can be accessed."),
        Q("Which level of protection lets an object's owner declare it either public or private, and nothing in between?",
          ["Sharing via access limitation", "*Full sharing or no sharing", "Sharing by capabilities", "Limited object use"],
          "Level 3: public (shared by all) or private (not shared)."),
        Q("Which level of protection extends 'sharing via access limitation' with access rights that can change dynamically?",
          ["Isolation", "Full sharing or no sharing", "*Sharing by capabilities", "No protection"],
          "Sharing by capabilities: rights can be changed by the owner, subject, computation context or the object itself."),
        Q("Concurrently running processes are hidden from each other. Which level of protection is that?",
          ["No protection", "*Isolation", "Limited object use", "Sharing via access limitation"],
          "Isolation is level 2 of the six levels."),
        Q("Which item is NOT one of the three dimensions of protection in Week 8?",
          ["Protected objects", "Security methods", "Protection levels", "*Encryption keys"],
          "The three dimensions are protected objects, security methods and protection levels."),
        Q("Why did protecting one user from another become necessary with the monitor stage of OS history?",
          ["Monitors connected computers to networks for the first time, exposing users", "*Multiprogramming let several users share the computer at once", "Monitors removed passwords, so other checks were needed", "Executives were too slow, so users waited in long queues"],
          "Before multiprogramming there was only one user, so no need to protect users from each other."),
        Q("A fence register holds the address where the OS ends. What does it protect?",
          ["*The resident OS from being corrupted by a faulty user program", "One user program from another user's program running at the same time", "A user's data from that same user's code", "Files on disk from unauthorized readers"],
          "A fence separates the OS from user space. It does nothing to separate users from each other."),
        Q("What does the bounds register add that a fence alone cannot provide?",
          ["A lower limit, so user code can't reach into the OS", "*An upper limit, so each user program is confined between base and bounds", "Encryption of memory, so other users see only ciphertext", "Page tables, so that each program can be split into equal-sized pages in memory"],
          "The base register is a variable fence (lower limit); the bounds register checks every address against an upper limit."),
        Q("Why would a system use TWO pairs of base/bounds registers?",
          ["To support two users at once, one pair each", "*One pair for code and one for data, so data address errors can't damage the code", "To double the amount of memory a program can address, by using two separate base addresses", "To implement paging, with one pair per page frame"],
          "Week 8: two pairs protect a user's instructions from the user's own data address errors."),
        Q("A program is loaded at address 40,000 but was written as if it started at 0. The OS adds 40,000 to every address. This is:",
          ["Paging", "*Relocation", "Segmentation", "Tagging"],
          "Relocation adds a constant relocation factor, the program's start address, to each address."),
        Q("In a segmentation scheme, how is a memory location addressed?",
          ["<page, offset>", "*<segment name, offset>", "<base, bounds>", "<frame, tag>"],
          "Segmentation uses <name, offset>; paging uses <page, offset>."),
        Q("What is the main advantage of paging over segmentation, according to Week 8?",
          ["Different access rights per page", "*All pages are the same size, so fragmentation is not a problem", "Pages match logical program units", "Pages are visible to the programmer, who can give each page its own rights"],
          "Equal-sized pages fit equal-sized frames. Segmentation's advantage is logical protection."),
        Q("In paged segmentation, which statement is correct?",
          ["*The programmer defines segments, and segments are broken into pages automatically", "The programmer defines pages, and pages are grouped into segments automatically", "Segments and pages must be the same size", "Only segments are used for protection, pages are removed"],
          "Combines segmentation's logical protection with paging's efficiency."),
        Q("If an OS can only control access at the record level, what happens when a user needs only one field?",
          ["The user gets nothing", "*The user must be given the whole record", "The OS encrypts the other fields of the record before handing it over", "The OS splits the record"],
          "Without control at the proper granularity, the OS must grant access to more data than necessary."),
        Q("Which is a problem of all-none file protection listed in Week 8?",
          ["Files can't be made public, so sharing is impossible", "*A password must be supplied by a human for each protected file access", "Users belong to many groups, so rights conflict", "It needs an ACL on every file, which takes far too much space in the directory"],
          "Problems: lack of trust for public files, hard to limit to trusted users, and the complexity of a password for every file."),
        Q("In the group protection scheme described in Week 8, how many groups can a user belong to?",
          ["Any number", "*Only one", "Exactly two", "None, groups are for files"],
          "The slide states a user belongs to only one group (Unix: user, group, others)."),
        Q("Which component generates an exception when something is wrong with a virtual address?",
          ["The fence register", "*The memory management unit (MMU)", "The file directory", "The reference monitor"],
          "Memory protection is part of address translation; the MMU raises the exception and the OS handles it."),
        Q("Which correctly orders data protection granularity from finest to coarsest?",
          ["File, record, field, byte", "*Bit, byte, word, field, record, file, volume", "Volume, file, record, field, word, byte, bit", "Byte, bit, field, file"],
          "Week 8 lists bit, byte, element/word, field, record, file, volume. Finer is harder to implement."),
        Q("Which is NOT one of the characteristics of trusted OS code in Week 7?",
          ["Functional correctness", "Enforcement of integrity", "Limited privileges", "*Unrestricted access"],
          "Trusted code minimizes access (limited privileges) and is rated at an appropriate confidence level."),
        Q("Which part of the security kernel controls every access to objects?",
          ["The fence", "The MMU", "*The reference monitor", "The audit log"],
          "Week 9: the reference monitor is the portion of the security kernel that controls references to objects."),
    ],
}
