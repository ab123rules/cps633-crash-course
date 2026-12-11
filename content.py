"""All course content, in page order. Each topic module defines TOPIC (see topics/__init__.py)."""
from topics import access, basics, exam_bank, hashmac, network, os as os_topic, program, pubkey, symmetric

TOPICS = [m.TOPIC for m in (basics, access, symmetric, hashmac, pubkey, program, os_topic, network)]
# Exam-level questions go after each topic's own questions, so existing question ids stay stable.
for _t in TOPICS:
    _t["quizzes"] = _t["quizzes"] + exam_bank.BANK.get(_t["id"], [])

# Mock exam: 45 multiple-choice questions in 120 minutes (Final Exam Information).
# Questions per topic, weighted by the emphasis list in the exam information.
MOCK_PLAN = {"basics": 6, "access": 6, "symmetric": 7, "hashmac": 4, "pubkey": 7, "program": 6, "os": 3, "network": 6}
MOCK_MINUTES = 120
MOCK_TOTAL = 45
# Share of each topic's mock questions drawn from the exam-level pool (when it has enough).
MOCK_EXAM_SHARE = 0.65
