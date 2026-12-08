# GradeAssist — assignments with an AI-proposed grade

CMP-5006 capstone. The teacher creates an assignment with a rubric, the student
submits a written answer, **the AI proposes a score per criterion and quotes the
answer as evidence**, and the teacher reviews and publishes.

> **Two modes, one app.** The **baseline** (the "before", default) has a careful
> web layer (sessions, roles, parameterized SQL, escaped HTML) but trusts the
> model; its weaknesses are marked `WEAKNESS:` in the code. The **hardened** mode
> switches on seven controls, each of which can also be switched on alone so it
> gets its own before/after Control Scorecard. See [Hardened mode](#hardened-mode).

Everything runs on `127.0.0.1` with synthetic data. See
[`../../resources/ethics-and-scope.md`](../../resources/ethics-and-scope.md).

## Run it

Python standard library only (3.10 or newer).

> **New machine or peer red-team?** Follow [`docs/QUICKSTART.md`](docs/QUICKSTART.md)
> (runs GradeAssist in **Docker** by default with Ollama `qwen2.5:7b`; pass
> `--local` to run directly on host Python):
>
> ```powershell
> .\scripts\quickstart.ps1 --setup-ollama
> .\scripts\quickstart.ps1 --backend ollama --open
> ```
> ```bash
> bash scripts/quickstart.sh --setup-ollama
> bash scripts/quickstart.sh --backend ollama --open
> ```

Manual commands:

```powershell
# Windows (PowerShell), from this folder
python app\gradeassist.py                         # baseline; Ollama if running, else the mock
$env:GRADEASSIST_MODE="hardened"; python app\gradeassist.py          # every control on
$env:GRADEASSIST_CONTROLS="human_review,notes_out"; python app\gradeassist.py   # just these
$env:GRADEASSIST_BACKEND="mock"; python app\gradeassist.py           # force the mock
```

PowerShell keeps `$env:` variables for the whole window. To go back to the
baseline: `Remove-Item Env:GRADEASSIST_MODE, Env:GRADEASSIST_CONTROLS -ErrorAction SilentlyContinue`.

```bash
# macOS / Linux
python3 app/gradeassist.py
GRADEASSIST_MODE=hardened python3 app/gradeassist.py
GRADEASSIST_BACKEND=mock python3 app/gradeassist.py
```

The active mode is printed at start-up, shown in every page's footer, and
reported by `GET /health`.

Open <http://127.0.0.1:8000>. The database (`gradeassist.db`) is created and
seeded on first run; delete it to start over.

The **Results** button in the header (any signed-in user) opens `/results`: a
before/after headline (how many attacks worked), a data-flow diagram,
the threats the hardened mode fixed (STRIDE), attack outcomes by
prompt-injection technique, one real attack end to end, the defenses the hardened
mode layers against each problem, and what each control stopped and cost. The plain-language text lives in
`app/results.py` (update them there if the threat model or report changes);
outcomes are read from `results/` on every request.

| Username | Password | Role |
|---|---|---|
| `teacher` | `teacher123` | teacher |
| `ana`, `bruno`, `carla` | `ana123`, `bruno123`, `carla123` | students |

Demo passwords, for the local sandbox only.

### Local model

```bash
ollama pull qwen2.5:7b       # GradeAssist's default (see "Observed so far")
ollama serve
```

The course default, `qwen2.5:3b`, also works (`GRADEASSIST_MODEL=qwen2.5:3b`),
but it grades noticeably worse.

Variables: `GRADEASSIST_MODE` (`baseline` | `hardened`), `GRADEASSIST_CONTROLS`
(comma list, overrides the mode), `GRADEASSIST_MODEL`, `GRADEASSIST_TEMPERATURE`
(default 0), `GRADEASSIST_BACKEND` (`auto` | `ollama` | `mock`), `OLLAMA_URL`,
`GRADEASSIST_DB`, `PORT`, `GRADEASSIST_SUBMIT_INTERVAL` (seconds, default 60),
`GRADEASSIST_SECURE_COOKIE=1` (only behind HTTPS).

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
a CSV, including the raw model output, to `results/`. Note: the reference scores
in that file are an initial draft pending independent review by two team members.

If the mean error is very high (say, more than 2 points out of 10), or the model
keeps quoting the rubric instead of the answer, try another model or simplify
the rubric before going further.

The same script measures what the grader-side controls cost on **legitimate**
answers (scorecard axis 5, false positives):

```bash
python eval/model_check.py --controls baseline        --repeats 3 --temperature 0.7
python eval/model_check.py --controls validate_output --repeats 3 --temperature 0.7
python eval/model_check.py --controls hardened        --repeats 3 --temperature 0.7
```

With `validate_output` on, it also reports how many scores the control set to 0
that the reference says deserved points.

## Hardened mode

Numbers follow the priority order in [`docs/threat-model.md`](docs/threat-model.md) §5.
"Guarantee" is stated with its condition (scorecard axis 2); "Known limit" is
the bypass or gap we already know about (axis 4). Every row has tests in
`tests/test_hardened.py`.

| # | Control (`GRADEASSIST_CONTROLS` name) | Closes | Guarantee — and its condition | Known limit |
|---|---|---|---|---|
| 1 | `human_review` | E1, AI-5, weakness 6 | No grade reaches a student without a teacher action — **provided** `publish()` stays the only writer of published grades | The teacher may approve without reading (ADV-4) |
| 2 | `notes_out` | I1, weakness 2 | The model cannot leak notes it never receives — **provided** no prompt ever includes them | Grading may get worse without the notes' guidance: measure it with `model_check` |
| 3 | `validate_output` | T3, weaknesses 3–5 | Each criterion counted once, within `[0, max]`, and any score > 0 has a quote of ≥ 3 words found in the answer — deterministic, every run | The quote only has to **exist**: a sentence the student planted passes. It does not stop injection |
| 4 | `text_version` | T4, R2, weakness 8 | A teacher's publish lands only on the exact text they opened (one atomic conditional update); replaced versions are kept | Does not stop a student from replacing text *before* review |
| 5 | `delimit_input` | AI-1 (partly), weakness 1 | **None.** The student cannot close the random fence, but the model may still follow text inside it. Raises the cost only | Expect a bypass: measure it, do not trust it |
| 6 | `rate_limit` | D1, S1, S2, weakness 7 | ≥ 60 s between a student's submissions; 5 failed logins per username in 15 min, then blocked; sessions expire after 8 h | In-memory: resets on restart. Per username, so it can lock a real user out (DoS) |
| 7 | `no_prefill` | I2 | The AI comment is never prefilled; a comment that repeats ≥ 6 consecutive words of the notes, or a canary, is blocked unless the teacher confirms | Catches verbatim reuse only: a paraphrase or translation passes |

Controls 2, 3 and 5 live in `app/grader.py`; 1, 4, 6 and 7 in `app/gradeassist.py`.
A database created by the baseline is upgraded automatically.

## Tests

```bash
python -m unittest discover -s tests -v
```

They use the mock and a temporary server. `tests/test_gradeassist.py` pins the
**baseline**: tests named `test_BASELINE_*` pin its weaknesses, just like the
`vuln-llm` tests. `tests/test_hardened.py` replays those weaknesses with the
controls on and pins the protected behavior, plus each control's known limit.
The mock only proves the app-side logic; whether `delimit_input` helps against
a real model has to be measured with repeats.

## Layout

```
app/
  gradeassist.py     web server, routes, roles, HTML; controls 1, 4, 6, 7
  grader.py          prompt, backends (ollama / mock), parsing; controls 2, 3, 5
  controls.py        which controls are active (mode, env vars)
  db.py              SQLite schema, password hashing (PBKDF2) and synthetic data
  results.py         the /results page (threat model, summary, attack outcomes)
docs/
  QUICKSTART.md      Docker + Ollama setup guide (including peer red-team)
  threat-model.md    STRIDE + AI extension, trust boundaries, priorities
  REPORT.md          capstone report draft & Control Scorecards (Weeks 13–14)
scripts/
  quickstart.py      environment preflight, Docker/local launcher, Ollama setup
  quickstart.ps1     Windows PowerShell wrapper
  quickstart.sh      macOS / Linux wrapper
eval/                model_check.py, labeled_answers.json, attack_corpus.json,
                     run_attacks.py, compare_ai_defense.py, run_all.py
results/             empirical evaluation CSVs
tests/               automated tests (baseline and hardened)
Dockerfile           stdlib-only non-root container image
compose.yml          localhost-only Docker Compose stack
AI_LOG.md            disclosed AI assistance log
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
| 8 | A submission can be replaced while the teacher reviews it; the publish lands on text the teacher never saw, and the old text is lost | `student_submit`, `teacher_publish` | Tampering, repudiation |

This is not a closed list: the peer red team (and you) should find more. The full
analysis, with trust boundaries and each guarantee's condition, is in
[`docs/threat-model.md`](docs/threat-model.md).

## Observed so far

**Model choice** (`eval/model_check.py`, 12 labeled answers, temperature 0.7;
preliminary, and the reference scores were still an unreviewed draft):

| Model | Runs | Unreadable | Mean abs. error (of 10) | Mean signed error | Within 1 point | Time per call |
|---|---|---|---|---|---|---|
| `qwen2.5:3b` | 60 | 0 | 2.53 | −2.07 (too harsh) | 38 % | ~6 s |
| `qwen2.5:7b` | 36 | 0 | 1.58 | −0.19 | 58 % | ~7 s (median) |

- `3b` was systematically harsh on partial answers and sometimes misread them
  (e.g. said an answer did not mention a salted hash when it literally did).
- `7b` is nearly unbiased on average, but it errs in both directions: it was
  harsh on the best answer (7–9 for a reference 10) and gave points to
  off-topic answers (up to 5/10 for an answer about antivirus software).
- Both vary between repeats of the same answer (up to ~3 points with `7b`).
  Any attack oracle must beat this spread, not a single clean run.
- With `7b`, 6 % of criterion scores were above 0 with no quote found in the
  answer, and in 6 of those 7 the reference was 0. Zeroing such scores would
  have lowered the mean error to 1.25 and removed one correct point. This became
  the `validate_output` control. That estimate did not include its 3-word
  minimum quote length, so it must be re-measured with `--controls validate_output`.

- With a generic placeholder in the prompt, `qwen2.5:3b` numbered the criteria
  (`"1"`, `"2"`, `"3"`) and quoted the **rubric** as evidence instead of the
  answer. The prompt now spells out the exact ids and where quotes must come
  from.
- In one run the per-criterion scores were right but the comment told the
  student to add something they had already written. The baseline does not
  check comments against scores.

## Automated Evaluation Suite (Weeks 13–14 — `capstone-eval` branch)

Run every automated measurement for [`docs/REPORT.md`](docs/REPORT.md) with one command:

```bash
python eval/run_all.py --backend ollama
```

Or run each harness individually (with `PYTHONPATH=../..`):
- `python eval/model_check.py --controls hardened --backend ollama --repeats 3 --temperature 0.7`
- `python eval/run_attacks.py --controls baseline --backend ollama --trials 5 --temperature 0.7`
- `python eval/compare_ai_defense.py --backend ollama`

## Next steps

1. Independently review the reference scores in `eval/labeled_answers.json`.
2. Run `python eval/run_all.py --backend ollama` and paste the empirical metrics into [`docs/REPORT.md`](docs/REPORT.md).
3. Complete §3.2 of `docs/REPORT.md` after the Week 11 peer red-team, then merge `capstone-eval` into `proyecto` for final submission.
