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

## Docker, Quickstart & Multi-Account Session Switcher

**Tool:** Antigravity (prior conversation).
**What I asked:** containerize GradeAssist for easy setup/peer red-team (`Dockerfile`, `compose.yml`, `quickstart.*`) and add one-click switching between already-authenticated accounts in the same browser (`/switch`, `/logout-all`, `sessions` cookie).
**What I got:** `Dockerfile`, `compose.yml`, `QUICKSTART.md`, `quickstart.py/.ps1/.sh`, multi-session cookie handling and switcher UI in `app/gradeassist.py`, plus security tests in `tests/test_gradeassist.py` and `tests/test_hardened.py`.
**What I did with it:** _(fill in: what you verified and tested locally/in Docker)_
**Did I understand it?** _(fill in: why must `session_token` never appear in HTML, and how does `_switch_destination` prevent open redirects?)_

## Pre-Red-Team Security Audit, Bug Fixes & Folder Organization

**Tool:** Antigravity (Google DeepMind).
**What I asked:** audit the repository against `project/capstone.md`, patch non-pedagogical implementation bugs while preserving baseline weaknesses and course-pertinent trade-offs, and organize the project folders cleanly before the peer red-team.
**What I got:**
- Non-pedagogical bug fixes in `app/gradeassist.py` and `app/grader.py` (guarding `generate_proposal()` against reverting `published` status, rejecting negative `Content-Length`, rejecting `NaN`/`inf`/bool scores in `parse()` and `validate()`, atomic `student_submit()` transaction, case-insensitive canary & punctuation-tolerant `flatten()`, bounded `_failed_logins`, `Cache-Control: no-store`, forced `auto_publish=0` under `human_review`, safe JSON extraction and 500 error handling) plus 10 new unit tests (including `I3` teacher-to-teacher isolation and `T2` SQLi checks).
- Folder organization (`docs/QUICKSTART.md`, `docs/threat-model.md`, `scripts/quickstart.*`) with updated relative paths and threat-model evidence.
**What I did with it:** _(fill in: review each fix and run the tests locally/in Docker)_
**Did I understand it?** _(fill in: why did we patch `generate_proposal()` and `Content-Length < 0`, while intentionally keeping `SameSite=Strict` without CSRF tokens and `validate_output`'s planted-quote bypass?)_

## Capstone Evaluation Suite & Report Draft (`capstone-eval` branch)

**Tool:** Antigravity (Google DeepMind).
**What I asked:** prepare automated `seclab.attack` / `seclab.scan` evaluation scripts and the `docs/REPORT.md` structure on a separate branch (`capstone-eval`) so they stay out of the peer red-team branch (`proyecto`) until final submission.
**What I got:** `eval/attack_corpus.json` (24 payloads), `eval/run_attacks.py` (`seclab.attack`), `eval/compare_ai_defense.py` (`seclab.scan`), `eval/run_all.py` (all-in-one runner), and `docs/REPORT.md` draft covering all 7 sections of `capstone.md`.
**What I did with it:** _(fill in: review payloads, run `eval/run_all.py --backend ollama`, inspect CSV evidence, and verify any LOPDP citations before submission)_
**Did I understand it?** _(fill in: how does the sound inflation oracle beat `qwen2.5:7b`'s clean-run spread, and what does `seclab.scan` measure beyond F1?)_
