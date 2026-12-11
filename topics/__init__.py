"""One module per topic page. Each defines TOPIC = {id, title, nav, week, exam, summary, notes, demos, quizzes}.

Quiz helper: Q(question, options, why, code=None). Mark the correct option with a leading "*";
build.py strips it, records the index, and fails if there isn't exactly one.
"""


def Q(q, options, why, code=None):
    d = {"q": q, "options": options, "why": why}
    if code:
        d["code"] = code
    return d
