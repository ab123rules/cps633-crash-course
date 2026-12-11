"""Build index.html: verify every answer key and demo answer in Python, then inject content."""
import hashlib
import html
import json
import math
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import content  # noqa: E402
import demos  # noqa: E402
from topics import exam_bank  # noqa: E402

WALKS = demos.walkthroughs()
PROBLEMS = []


def fail(msg):
    PROBLEMS.append(msg)
    print("PROBLEM:", msg)


def inline(text):
    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    return text


def md(src, where):
    out, para, items, rows = [], [], [], []
    lines = src.strip("\n").split("\n")
    i = 0

    def flush():
        nonlocal para, items, rows
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para = []
        if items:
            out.append("<ul>" + "".join("<li>" + inline(x) + "</li>" for x in items) + "</ul>")
            items = []
        if rows:
            head, body = rows[0], rows[1:]
            for r in body:
                if len(r) != len(head):
                    fail(f"{where}: table row has {len(r)} cells, header has {len(head)}: {r}")
            t = '<div class="table-wrap"><table><thead><tr>' + "".join("<th>" + inline(c) + "</th>" for c in head) + "</tr></thead><tbody>"
            for r in body:
                t += "<tr>" + "".join("<td>" + inline(c) + "</td>" for c in r) + "</tr>"
            out.append(t + "</tbody></table></div>")
            rows = []

    while i < len(lines):
        s = lines[i].strip()
        if s.startswith("```"):
            flush()
            j = i + 1
            block = []
            while not lines[j].strip().startswith("```"):
                block.append(lines[j])
                j += 1
            out.append('<pre class="code"><code>' + html.escape("\n".join(block), quote=False) + "</code></pre>")
            i = j + 1
            continue
        if not s:
            flush()
        elif s.startswith("## "):
            flush()
            out.append("<h3>" + inline(s[3:]) + "</h3>")
        elif s.startswith("!! "):
            flush()
            out.append('<div class="callout trap"><span class="callout-label">Trap</span><p>' + inline(s[3:]) + "</p></div>")
        elif s.startswith("WALK: "):
            flush()
            name = s[6:].strip()
            if name not in WALKS:
                fail(f"{where}: unknown WALK {name}")
            out.append('<div class="walk-slot" data-walk="' + html.escape(name) + '"></div>')
        elif s.startswith("TIP: "):
            flush()
            out.append('<div class="callout tip"><span class="callout-label">Tip</span><p>' + inline(s[5:]) + "</p></div>")
        elif s.startswith("- "):
            if para:
                out.append("<p>" + inline(" ".join(para)) + "</p>")
                para = []
            items.append(s[2:])
        elif re.match(r"^\d+\. ", s):
            flush()
            ol = []
            while i < len(lines) and re.match(r"^\d+\. ", lines[i].strip()):
                ol.append(re.sub(r"^\d+\. ", "", lines[i].strip()))
                i += 1
            out.append("<ol>" + "".join("<li>" + inline(x) + "</li>" for x in ol) + "</ol>")
            continue
        elif s.startswith("|"):
            if para or items:
                p, it = para, items
                para, items = [], []
                if p:
                    out.append("<p>" + inline(" ".join(p)) + "</p>")
                if it:
                    out.append("<ul>" + "".join("<li>" + inline(x) + "</li>" for x in it) + "</ul>")
            rows.append([c.strip() for c in s.strip("|").split("|")])
        else:
            para.append(s)
        i += 1
    flush()
    html_out = "\n".join(out)
    if "**" in re.sub(r"<[^>]+>", "", html_out):
        fail(f"{where}: unmatched ** left in notes")
    return html_out


def prepare_quiz(q, qid):
    """Strip the '*' answer marker, check the question, return the page copy."""
    tf = bool(q.get("tf"))
    marked = [j for j, o in enumerate(q["options"]) if o.startswith("*")]
    if len(marked) != 1:
        fail(f"{qid}: {len(marked)} options marked correct (need exactly 1): {q['q']}")
        marked = [0]
    opts = [o[1:] if o.startswith("*") else o for o in q["options"]]
    right = opts[marked[0]]
    # Authors tend to put the answer in the same slot; reorder options so the key isn't guessable.
    # Numeric option sets are sorted instead; the order is fixed per question id, so builds are stable.
    if tf:
        pass   # True stays first
    elif all(re.fullmatch(r"[\d,.]+", o.strip()) for o in opts):
        opts = sorted(opts, key=lambda o: float(o.replace(",", "")))
    else:
        random.Random(int(hashlib.sha256(qid.encode()).hexdigest(), 16)).shuffle(opts)
    marked = [opts.index(right)]
    if tf:
        if opts != ["True", "False"]:
            fail(f"{qid}: a True/False question needs exactly the options True, False")
    elif not 4 <= len(opts) <= 5:
        fail(f"{qid}: {len(opts)} options (need 4 or 5)")
    if len(set(o.strip().lower() for o in opts)) != len(opts):
        fail(f"{qid}: duplicate options {opts}")
    if not q.get("why", "").strip():
        fail(f"{qid}: no explanation")
    out = {"id": qid, "q": q["q"], "options": opts, "answer": marked[0], "why": q["why"]}
    if not 0 <= out["answer"] < len(opts):
        fail(f"{qid}: answer index out of range")
    if q.get("code"):
        out["code"] = q["code"]
    if q.get("exam"):
        out["exam"] = True
    if tf:
        out["tf"] = True
    if q.get("exam") and "Beyond the slides" not in q["why"] and "BEYOND" in q["why"]:
        fail(f"{qid}: unexpanded BEYOND marker")
    for txt in [q["q"], q["why"]] + opts:
        if "—" in txt:
            fail(f"{qid}: em dash in text")
    return out


def main():
    bad = demos.verify()
    for b in bad:
        fail("demo: " + b)
    exported = demos.export()
    for name, w in exported["walks"].items():
        if not w["steps"]:
            fail("walkthrough with no steps: " + name)

    topics, seen_ids, seen_q = [], set(), {}
    demo_kinds = {"blp", "cw", "modes", "sbox", "sorter", "dhcalc", "rsacalc"}
    for t in content.TOPICS:
        if t["id"] in seen_ids:
            fail("duplicate topic id " + t["id"])
        seen_ids.add(t["id"])
        for d in t["demos"]:
            if d not in demo_kinds:
                fail(f"{t['id']}: unknown demo {d}")
        qs = []
        for n, q in enumerate(t["quizzes"], 1):
            qid = f"{t['id']}-{n}"
            pq = prepare_quiz(q, qid)
            key = pq["q"].strip().lower()
            if key in seen_q:
                fail(f"{qid}: same question text as {seen_q[key]}")
            seen_q[key] = qid
            qs.append(pq)
        if len(qs) < 20:
            fail(f"{t['id']}: only {len(qs)} questions (need at least 20)")
        if "—" in t["notes"] + t["summary"]:
            fail(f"{t['id']}: em dash in notes")
        topics.append(dict(t, notes=md(t["notes"], t["id"]), quizzes=qs))

    plan = content.MOCK_PLAN
    if set(plan) != {t["id"] for t in topics}:
        fail("mock plan topics do not match the topic pages")
    if sum(plan.values()) != content.MOCK_TOTAL:
        fail(f"mock plan adds up to {sum(plan.values())}, not {content.MOCK_TOTAL}")
    for t in topics:
        if plan.get(t["id"], 0) > len(t["quizzes"]):
            fail(f"mock wants {plan[t['id']]} from {t['id']} but it has {len(t['quizzes'])}")
    for q in exported["modesPractice"]:
        if not 0 <= q["answer"] < len(q["options"]):
            fail("modes practice answer out of range")
    for x in exported["sorter"]:
        if x["answer"] not in ("Hash", "MAC", "Signature"):
            fail("sorter answer " + x["answer"])

    # Length cue: the right option should not usually be the longest one (base rate 20-25%).
    long_rate = {}
    for t in topics:
        hits = 0
        mc = [q for q in t["quizzes"] if not q.get("tf")]
        for q in mc:
            lens = [len(o) for o in q["options"]]
            if lens[q["answer"]] == max(lens) and lens.count(max(lens)) == 1:
                hits += 1
        long_rate[t["id"]] = (hits, len(mc))
        if hits > 0.35 * len(mc):
            fail(f"{t['id']}: correct option is the longest in {hits} of {len(mc)} questions (limit 35%)")

    for b in exam_bank.verify():
        fail("exam bank: " + b)
    share = content.MOCK_EXAM_SHARE
    for t in topics:
        need = math.ceil(share * plan[t["id"]])
        pool = sum(1 for q in t["quizzes"] if q.get("exam"))
        if pool < need:
            fail(f"{t['id']}: only {pool} exam-level questions, mock needs {need}")
    if sum(math.ceil(share * n) for n in plan.values()) < 0.6 * content.MOCK_TOTAL:
        fail("mock exam-level share below 60%")

    slots = [0] * 5
    for t in topics:
        for q in t["quizzes"]:
            if not q.get("tf"):
                slots[q["answer"]] += 1
    if max(slots[:4]) > 0.4 * sum(slots):
        fail(f"answer positions are lopsided: {slots}")

    if PROBLEMS:
        sys.exit(f"Verification failed: {len(PROBLEMS)} problem(s)")

    nq = sum(len(t["quizzes"]) for t in topics)
    print("Verified answer keys and demo answers:")
    for t in topics:
        sections = t["notes"].count("<h3>")
        ne = sum(1 for q in t["quizzes"] if q.get("exam"))
        print(f"  {t['id']:<10} {sections:>2} note sections  {len(t['quizzes']):>2} questions ({ne} exam-level)  demos: {', '.join(t['demos']) or '-'}  mock: {plan[t['id']]}")
    print(f"  answer positions A-E: {slots}")
    print("  correct option strictly longest: " + ", ".join(f"{k} {h}/{n} ({h / n:.0%})" for k, (h, n) in long_rate.items()))
    print(f"  total: {nq} questions; mock draws {content.MOCK_TOTAL} in {content.MOCK_MINUTES} min")
    print(f"  demo practice: {len(exported['acPractice'])} BLP/Biba, {len(exported['cwPractice'])} Chinese Wall, "
          f"{len(exported['modesPractice'])} modes, {len(exported['sboxPractice'])} S-box, {len(exported['dhTasks'])} DH, "
          f"{len(exported['rsaTasks'])} RSA, {len(exported['sorter'])} sorter; walkthroughs: {', '.join(exported['walks'])}")

    data = {"topics": topics, "demos": exported, "mockPlan": plan, "mockMinutes": content.MOCK_MINUTES, "mockExamShare": content.MOCK_EXAM_SHARE}
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    tpl = (HERE / "template.html").read_text(encoding="utf-8")
    if "/*__DATA__*/null" not in tpl:
        sys.exit("template has no data slot")
    page = tpl.replace("/*__DATA__*/null", blob)
    (HERE / "index.html").write_text(page, encoding="utf-8")
    print("Wrote index.html", len(page) // 1024, "KB")

    # Standalone copy for ordinary hosting (Netlify etc.). Only public/ gets published.
    standalone = (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">\n'
        "<style>:root{color-scheme:light;padding-top:env(safe-area-inset-top,0px);"
        "padding-bottom:env(safe-area-inset-bottom,0px)}body{margin:0;font-size:14px;"
        "font-family:system-ui,sans-serif}img{max-width:100%}[hidden]{display:none!important}</style>\n"
        "</head>\n<body>\n" + page + "\n</body>\n</html>\n"
    )
    (HERE / "public").mkdir(exist_ok=True)
    (HERE / "public" / "index.html").write_text(standalone, encoding="utf-8")
    print("Wrote public/index.html", len(standalone) // 1024, "KB")


if __name__ == "__main__":
    main()
