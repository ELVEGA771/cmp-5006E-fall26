# AI_LOG — GradeAssist

## Baseline version of the app

**Tool:** Claude (Anthropic), in conversation.
**What I asked:** app ideas for the capstone; then, to implement the assignment
platform with an AI-proposed grade, and later to translate everything to English.
**What I got:** `app/gradeassist.py`, `app/grader.py`, `app/db.py`, the tests in
`tests/`, `eval/model_check.py`, the draft `eval/labeled_answers.json` and the
README.
**What I did with it:** _(fill in: what you reviewed, changed or rejected)_
**Reference scores:** the draft was written by the AI. _(fill in: who reviewed
them and what was corrected)_
**Did I understand it?** _(fill in honestly; the checkpoint is closed-book)_

## Model check, first runs

**What happened:** the first `qwen2.5:3b` run (app still in Spanish) showed 40 of
60 runs as 0. The AI-written parser was discarding every criterion because the
model numbered them ("1", "2", "3") instead of using the ids, and it quoted the
rubric as evidence. Fixed the prompt template and the parser; the check now saves
the raw output and reports unreadable runs separately.
**Lesson:** _(fill in)_
