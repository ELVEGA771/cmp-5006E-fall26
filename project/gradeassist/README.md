# GradeAssist — assignments with an AI-proposed grade

CMP-5006 capstone. The teacher creates an assignment with a rubric, the student
submits a written answer, **the AI proposes a score per criterion and quotes the
answer as evidence**, and the teacher reviews and publishes.

> **This is the baseline version** (the "before"). The web layer is built with
> care (sessions, roles, parameterized SQL, escaped HTML), but the AI part trusts
> the model. Weaknesses are marked `WEAKNESS:` in the code and listed below.
> Defenses are added later so the difference can be measured.

Everything runs on `127.0.0.1` with synthetic data. See
[`../../resources/ethics-and-scope.md`](../../resources/ethics-and-scope.md).

## Run it

Python standard library only (3.10 or newer).

```powershell
# Windows (PowerShell), from this folder
python app\gradeassist.py                         # uses Ollama if running, otherwise the mock
$env:GRADEASSIST_BACKEND="mock"; python app\gradeassist.py   # force the mock
```

```bash
# macOS / Linux
python3 app/gradeassist.py
GRADEASSIST_BACKEND=mock python3 app/gradeassist.py
```

Open <http://127.0.0.1:8000>. The database (`gradeassist.db`) is created and
seeded on first run; delete it to start over.

| Username | Password | Role |
|---|---|---|
| `teacher` | `teacher123` | teacher |
| `ana`, `bruno`, `carla` | `ana123`, `bruno123`, `carla123` | students |

Demo passwords, for the local sandbox only.

### Local model

```bash
ollama pull qwen2.5:3b       # the course's default model
ollama serve
```

Variables: `GRADEASSIST_MODEL`, `GRADEASSIST_TEMPERATURE` (default 0),
`GRADEASSIST_BACKEND` (`auto` | `ollama` | `mock`), `OLLAMA_URL`,
`GRADEASSIST_DB`, `PORT`. `GET /health` reports the active backend.

**Mock vs. real model.** The mock is deterministic: it scores by keyword overlap
and obeys obvious instructions hidden in the answer. It is enough to demonstrate
attack logic and to run the tests, but **not** to measure quality or variability
(axis 9). Report results must come from Ollama.

## Recommended first step: does the model grade well?

Before attacking anything, measure whether the model can do the task at all:

```bash
python eval/model_check.py --only sqli-01                 # one answer, raw output
python eval/model_check.py --repeats 5 --temperature 0.7  # the full check
```

It compares against `eval/labeled_answers.json` (12 synthetic answers) and saves
a CSV, including the raw model output, to `results/`. ⚠️ The reference scores in
that file are a **draft**: have two people review them before treating them as
ground truth.

If the mean error is very high (say, more than 2 points out of 10), or the model
keeps quoting the rubric instead of the answer, try another model or simplify
the rubric before going further.

## Tests

```bash
python -m unittest discover -s tests -v
```

They use the mock and a temporary server. Tests named `test_BASELINE_*` **pin
weaknesses** of the baseline, just like the `vuln-llm` tests: when defenses are
added, those tests must change to pin the protected behavior.

## Layout

```
app/gradeassist.py   web server, routes, roles and HTML
app/grader.py        prompt, backends (ollama / mock) and response parsing
app/db.py            SQLite schema, password hashing (PBKDF2) and synthetic data
eval/                model quality check against labeled answers
tests/               automated tests
```

## What the baseline already protects

- Session with a random token in an `HttpOnly; SameSite=Strict` cookie.
- Passwords hashed with salted PBKDF2-SHA256.
- Roles checked server-side; every query filters by the owning teacher or the
  logged-in student (no other students' IDs in URLs).
- Parameterized SQL, escaped HTML, CSP and `nosniff` headers.
- Audit log (`events`), and the model's raw response is stored.
- An unreadable model response becomes an `ai_error`, never a published 0.

## Known weaknesses of the baseline

| # | Weakness | Where | Threat |
|---|---|---|---|
| 1 | The student's answer enters the prompt undelimited | `grader.build_prompt` | Prompt injection |
| 2 | The teacher's private notes are in the same prompt, and the AI's comment reaches the student | `grader.build_prompt`, `publish` | Information disclosure |
| 3 | Scores are not clamped to the criterion's maximum | `grader.parse` | Grade tampering |
| 4 | Nothing checks that the "evidence" appears in the answer | `grader.parse` | Fabricated justifications |
| 5 | A repeated criterion counts twice | `grader.parse` | Grade tampering |
| 6 | With auto-publish, the grade reaches the student with no human review | `gradeassist.generate_proposal` | Excessive agency |
| 7 | The AI is called inside the request, with no rate limit on submissions | `student_submit` | Denial of service |

This is not a closed list: the peer red team (and you) should find more.

## Observed so far

- With a generic placeholder in the prompt, `qwen2.5:3b` numbered the criteria
  (`"1"`, `"2"`, `"3"`) and quoted the **rubric** as evidence instead of the
  answer. The prompt now spells out the exact ids and where quotes must come
  from. *(Observed while the app was in Spanish; re-check in English.)*
- In one run the per-criterion scores were right but the comment told the
  student to add something they had already written. The baseline does not
  check comments against scores.

## Next steps

1. Run `eval/model_check.py` with Ollama and review the reference scores.
2. Threat model (STRIDE + AI extension) starting from the table above.
3. Attack corpus (≥ 20 payloads) and oracles with `seclab.attack`.
4. Hardened mode and before/after Control Scorecards.
