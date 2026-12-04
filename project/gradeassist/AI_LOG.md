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

## Threat model draft

**What I asked:** a threat model (STRIDE + AI extension) for the baseline.
**What I got:** `threat-model.md`, plus a new pinned test
(`test_BASELINE_publish_lands_on_text_the_teacher_never_reviewed`) for threat T4,
which the AI found by code review and then reproduced.
**What I did with it:** _(fill in: which rows you agree with, changed or removed;
which priorities you reordered)_
**Did I understand it?** _(fill in: can you explain TB-2, T4 and why AI-1's
mitigation (a) has no guarantee, without notes?)_

## Hardened mode

**What I asked:** implement the hardening plan from `threat-model.md` §5.
**What I got:** `app/controls.py`; controls in `app/grader.py` and
`app/gradeassist.py`; `tests/test_hardened.py` (18 tests); `--controls` in
`eval/model_check.py`; README and threat-model §7.
**Design choice:** each control can be switched on alone so each gets its own
scorecard. The AI suggested this; _(fill in: do you agree?)_
**What I did with it:** _(fill in)_
**Did I understand it?** _(fill in: why is `publish()` an atomic conditional
update, and why does `validate_output` not stop injection?)_
