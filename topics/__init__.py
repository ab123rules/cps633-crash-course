"""One module per topic page. Each defines TOPIC = {id, title, nav, week, exam, summary, notes, demos, quizzes}.
topics/exam_bank.py adds exam-level questions (modelled on past finals) to each topic.

Quiz helper: Q(question, options, why, code=None, exam=False, tf=False). Mark the correct option with a
leading "*"; build.py strips it, records the index, and fails if there isn't exactly one.
tf=True marks a True/False question (options exactly "True", "False"; not shuffled).
"""


def Q(q, options, why, code=None, exam=False, tf=False):
    d = {"q": q, "options": options, "why": why}
    if code:
        d["code"] = code
    if exam:
        d["exam"] = True
    if tf:
        d["tf"] = True
    return d
