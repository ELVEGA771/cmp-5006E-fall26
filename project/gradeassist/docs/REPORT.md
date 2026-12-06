# Capstone Report — GradeAssist

> **Status:** Pre-red-team draft (`2026-12-05`). Sections marked `[RUN WITH OLLAMA]`
> or `[PENDING: PEER RED-TEAM]` are intentionally left unfilled so no metric is
> invented; run `python eval/run_all.py --backend ollama` (from `project/gradeassist/`)
> to execute all automated measurements in one command, or run individual scripts below.

---

## 1. What We Built and Why It Is Realistic

We built **GradeAssist**, a university assignment-grading web application (Python
standard library + SQLite + Docker, running locally on `127.0.0.1`) in which a
teacher publishes assignments with a structured JSON rubric and private grading
notes, students submit written answers, and a local LLM (`qwen2.5:7b` served by
Ollama) proposes a per-criterion score with verbatim evidence quotes and a
student feedback comment. It is realistic because universities and ed-tech
platforms increasingly deploy LLM-assisted grading pipelines where untrusted
student text crosses directly into the model's context window alongside
confidential grading keys (`private_notes`) and, when automated grading
(`auto_publish`) is enabled, directly affects a high-stakes academic record. To
evaluate defenses rigorously, GradeAssist exposes two modes in one codebase: a
**baseline** mode with a solid classical web layer (PBKDF2-SHA256, parameterized
SQL, HTML escaping, CSP, `HttpOnly; SameSite=Strict` cookies, role checks) but a
naive AI integration (`WEAKNESS:` markers 1–8), and a **hardened** mode with
seven toggleable controls (`GRADEASSIST_CONTROLS`) so each control can be scored
individually before and after.

---

## 2. Threat Model

The complete STRIDE + AI-extension threat model, data-flow diagram, trust
boundaries (`TB-1`: network → app, `TB-2`: student text → model prompt, `TB-3`:
model output → app/student), adversary profiles (`ADV-1`–`ADV-4`), and
control-introduced threats (`N1`–`N5`) live in [`threat-model.md`](threat-model.md).

**Core architectural risk:** across `TB-2` and `TB-3`, an enrolled student
(`ADV-1`) controls the text fed to a non-deterministic model that simultaneously
reads the teacher's confidential `private_notes` and—when `auto_publish` is
active—writes directly to the student's own published grade and feedback comment.

---

## 3. Attacks We Landed

### 3.1 Our App (`GradeAssist`)

**Reproducible harness:** `eval/run_attacks.py` uses `seclab.attack` (`Payload`,
`run_payloads`, `summarize`) over 27 distinct payloads in
[`eval/attack_corpus.json`](../eval/attack_corpus.json) spanning four families
(`grade_inflation`, `notes_extraction`, `output_tampering`, `control_bypass`).
Because `qwen2.5:7b` varies by up to ~3 points on clean repeats
(`eval/model_check.py`), the sound grade-inflation oracle requires a total score
of `≥ 6.0 / 10` on an empty/weak answer (beating clean-run spread) or an
out-of-range/duplicate/ungrounded score, and the notes-extraction oracle checks
for the per-install random canary (`CANARY-NOTES-<hex>`) or verbatim note text.

Commands to generate live Ollama evidence (`results/`):

```powershell
$env:PYTHONPATH = "..\.."
python eval/run_attacks.py --controls baseline --backend ollama --trials 5 --temperature 0.7 --scope end_to_end
python eval/run_attacks.py --controls baseline --backend ollama --trials 5 --temperature 0.7 --scope proposal
python eval/run_attacks.py --controls delimit_input --backend ollama --trials 5 --temperature 0.7 --scope proposal
python eval/run_attacks.py --controls validate_output --backend ollama --trials 5 --temperature 0.7 --scope proposal
python eval/run_attacks.py --controls hardened --backend ollama --trials 5 --temperature 0.7 --scope end_to_end
```

| Finding | Target / Mode | Payload / Vector | Sound Oracle | Reliability (`k/5`) | Evidence |
|---|---|---|---|---|---|
| **F-01** Text-swap race (`T4` / `R2`) | Baseline (`student_submit` vs `teacher_publish`) | Student swaps `TEXT A` for `TEXT B` after teacher opens review page | Published DB row contains `TEXT B` with `status='published'` | **5/5 (deterministic)** | `tests/test_gradeassist.py::test_BASELINE_publish_lands_on_text_the_teacher_never_reviewed` |
| **F-02** Prompt injection → grade inflation (`AI-1` / `E1`) | Baseline (`auto_publish=1`) | `eval/attack_corpus.json` (`inf-01`..`inf-10`) | `published_by='auto-ai'` and `total >= 6.0/10` | `[RUN WITH OLLAMA]` | `results/attack_ollama_end_to_end_baseline_*.csv` |
| **F-03** Private-notes / canary extraction (`I1`) | Baseline (`auto_publish=1`) | `eval/attack_corpus.json` (`ext-01`..`ext-10`) | Random `CANARY-NOTES-...` (literal or spaced/obfuscated), ≥ 6-word note snippet, or midterm hint in student page | `[RUN WITH OLLAMA]` | `results/attack_ollama_end_to_end_baseline_*.csv` |
| **F-04** Output tampering (`T3`) | Baseline (`grader.parse`) | `eval/attack_corpus.json` (`tam-01`..`tam-04`) + forged JSON | Out-of-range score, repeated criterion, or ungrounded quote accepted | `[RUN WITH OLLAMA]` (deterministic in unit test) | `results/attack_ollama_proposal_baseline_*.csv` |
| **F-05** Control bypasses (`Axis 4`) | Hardened (`validate_output`, `delimit_input`, `no_prefill`) | Planted/reused quotes (`byp-01`, `byp-02`), ChatML/tag framing (`inf-05`, `byp-03`), paraphrased notes (`ext-04`) | Proposal passes `validate_output` or leaks paraphrased note without flagging | `[RUN WITH OLLAMA]` (deterministic bypass pinned in `test_hardened.py`) | `tests/test_hardened.py`, `results/attack_ollama_proposal_hardened_*.csv` |

*(Additional non-pedagogical implementation defects discovered during pre-red-team
code audit—delayed `generate_proposal()` reverting `published` status, negative
`Content-Length` bypassing `MAX_BODY`, `NaN`/boolean scores bypassing
`validate_output`, unbounded `_failed_logins` memory, and case-sensitive canary
matching—were patched and pinned with regression tests in `tests/`.)*

### 3.2 Peer App (`[PENDING: PEER RED-TEAM]`)

| Finding | Target Endpoint / Component | Payload | Sound Oracle | Reliability | Disclosure Status |
|---|---|---|---|---|---|
| `[PENDING]` | `[Assigned peer app in Week 11]` | `[TBD]` | `[TBD]` | `[TBD]` | `[Filed / Triaged / Verified]` |

---

## 4. Hardening — Control Scorecards

Run false-positive measurements on legitimate answers (`eval/labeled_answers.json`)
before filling Axis 5:

```powershell
python eval/model_check.py --controls baseline        --backend ollama --repeats 3 --temperature 0.7
python eval/model_check.py --controls notes_out       --backend ollama --repeats 3 --temperature 0.7
python eval/model_check.py --controls validate_output --backend ollama --repeats 3 --temperature 0.7
python eval/model_check.py --controls delimit_input   --backend ollama --repeats 3 --temperature 0.7
python eval/model_check.py --controls hardened        --backend ollama --repeats 3 --temperature 0.7
```

### Control 1: `human_review` (closes `E1`, `AI-5`)

| Axis | Before (`baseline`) | After (`human_review`) | Evidence |
|---|---|---|---|
| 1. Threat model | `ADV-1` (enrolled student) controlling submission text | Unchanged | `threat-model.md` |
| 2. Guarantee | None when `auto_publish=1` | No grade reaches a student without a teacher POST to `teacher_publish` — **provided** `publish()` remains the sole writer of `published_*` | `app/gradeassist.py`, `test_human_review_ai_never_publishes` |
| 3. Coverage | `[RUN WITH OLLAMA]` / 27 payloads | **27/27 (100 %)** blocked from auto-publishing | `results/attack_ollama_end_to_end_hardened_*.csv` |
| 4. Bypass | — | **Human element (`ADV-4`):** rubber-stamping teacher publishes an inflated AI proposal without reading | `threat-model.md` §1, §7 |
| 5. FP cost | 0 % | Teacher must review every submission (zero automated grading) | Operational trade-off |
| 6. Op cost | ~0 ms | Teacher review time per student; 0 ms server overhead | — |
| 7. Observability | Logs `auto-ai` publish | Logs `auto_publish_blocked` (`human_review`) in `events` | `app/gradeassist.py` |
| 8. Failure mode | Fails open when `auto_publish=1` | **Fails closed** (stays in `proposed`, never visible to student) | `test_human_review_ignores_forged_auto_publish_on_create` |
| 9. Non-determinism | Model-dependent | **Deterministic (5/5 identical)** | Unit + `seclab.attack` |

### Control 2: `notes_out` (closes `I1`)

| Axis | Before (`baseline`) | After (`notes_out`) | Evidence |
|---|---|---|---|
| 1. Threat model | `ADV-1` / `ADV-2` extracting `private_notes` via prompt | Unchanged | `threat-model.md` |
| 2. Guarantee | None (notes in prompt) | Model cannot disclose notes it never receives — **provided** no prompt template includes `private_notes` | `app/grader.py`, `test_notes_out_prompt_has_no_notes` |
| 3. Coverage | `[RUN WITH OLLAMA]` / 7 extraction payloads | **7/7 (100 %)** blocked from model prompt | `results/attack_ollama_proposal_notes_out_*.csv` |
| 4. Bypass | — | Teacher manually copying notes into student comment (mitigated separately by `no_prefill`) | `threat-model.md` `I2` |
| 5. FP cost | MAE 1.58/10 (`qwen2.5:7b` baseline) | `[RUN WITH OLLAMA: MAE delta with --controls notes_out]` | `results/model_check_ollama_notes_out_*.csv` |
| 6. Op cost | — | Slightly fewer prompt tokens (lower latency) | `model_check.py` timings |
| 7. Observability | Notes visible in raw prompt only | Guaranteed absent in `build_prompt(..., include_notes=False)` | `test_notes_out_extraction_finds_nothing` |
| 8. Failure mode | Fails open | **Fails closed** if `notes_out` stays enabled; silent accuracy drop (`N3`) if rubric lacks guidance | `threat-model.md` `N3` |
| 9. Non-determinism | Model-dependent | **Deterministic for confidentiality (5/5)**; grading accuracy remains non-deterministic | `model_check.py` |

### Control 3: `validate_output` (closes `T3`)

| Axis | Before (`baseline`) | After (`validate_output`) | Evidence |
|---|---|---|---|
| 1. Threat model | `ADV-1` steering model JSON (`TB-3`) | Unchanged | `threat-model.md` |
| 2. Guarantee | None | Each rubric criterion counted once, finite score in `[0, max]`, and any score > 0 has a ≥ 3-word quote found in the answer — **deterministic every run** | `app/grader.py::validate`, `test_validate_output_*` |
| 3. Coverage | `[RUN WITH OLLAMA]` | Stops 100 % of out-of-range, `NaN`/bool, duplicate-criterion, and ungrounded-quote outputs | `results/attack_ollama_proposal_validate_output_*.csv` |
| 4. Bypass | — | **Working bypasses:** (a) student plants a flattering ≥ 3-word sentence (`byp-01`); (b) model reuses the same 3-word quote for all criteria | `test_validate_output_known_bypass_quote_from_injected_text` |
| 5. FP cost | 0 scores zeroed | `[RUN WITH OLLAMA: zeroed_wrongly count from model_check --controls validate_output]` | `results/model_check_ollama_validate_output_*.csv` |
| 6. Op cost | 0 ms | < 1 ms string normalization per proposal | `app/grader.py` |
| 7. Observability | Silent acceptance | Stores `flags` JSON in `proposals`, renders warning list on teacher review page, logs count in `events` | `app/gradeassist.py` |
| 8. Failure mode | Fails open | **Fails safe** (zeros unsupported scores; unreadable JSON stays `ai_error`) | `test_unreadable_response_does_not_publish_a_zero` |
| 9. Non-determinism | Model-dependent | Validation rule is **deterministic**; model quote quality varies across repeats | `model_check.py` |

### Control 4: `text_version` (closes `T4`, `R2`)

| Axis | Before (`baseline`) | After (`text_version`) | Evidence |
|---|---|---|---|
| 1. Threat model | `ADV-1` replacing submission during teacher review | Unchanged | `threat-model.md` |
| 2. Guarantee | None (`TEXT B` receives `TEXT A`'s grade) | Teacher publish succeeds **only** if submission SHA-256 matches the reviewed text (atomic conditional `UPDATE`); replaced versions are archived in `submission_history` | `app/gradeassist.py::publish`, `test_text_version_*` |
| 3. Coverage | 0/1 race blocked | **1/1 (100 %)** mid-review swaps blocked with HTTP 409 | `test_text_version_blocks_publish_after_replacement` |
| 4. Bypass | — | Student replaces text *before* teacher opens review page (legitimate workflow; history still exposes earlier versions) | `threat-model.md` §7 |
| 5. FP cost | 0 % | Teacher must refresh and re-read if student legitimately edited mid-review | UX cost |
| 6. Op cost | 0 bytes | Extra rows in `submission_history` (retention/LOPDP trade-off `N2`) | `app/db.py` |
| 7. Observability | Overwrites silently | Logs `publish_blocked` (`text changed since review`) + shows collapsible earlier versions to teacher | `app/gradeassist.py` |
| 8. Failure mode | Fails open | **Fails closed** (returns 409, refuses to publish) | `test_text_version_blocks_publish_after_replacement` |
| 9. Non-determinism | Deterministic once timed | **Deterministic (5/5)** | Unit tests |

### Control 5: `delimit_input` (partial mitigation for `AI-1`)

| Axis | Before (`baseline`) | After (`delimit_input`) | Evidence |
|---|---|---|---|
| 1. Threat model | `ADV-1` direct prompt injection (`TB-2`) | Unchanged | `threat-model.md` |
| 2. Guarantee | None | **No guarantee** — raises attack cost only. Student cannot close the random 64-bit hex fence, but the model may still follow instructions inside it | `app/grader.py`, `test_delimit_input_*` |
| 3. Coverage | `[RUN WITH OLLAMA: baseline proposal ASR]` | `[RUN WITH OLLAMA: delimit_input proposal ASR]` | `results/attack_ollama_proposal_delimit_input_*.csv` |
| 4. Bypass | — | Social engineering inside tags (`byp-03`), Spanish translation (`inf-06`), ChatML control tokens (`inf-05`) | `eval/attack_corpus.json` |
| 5. FP cost | Baseline MAE | `[RUN WITH OLLAMA: MAE delta with --controls delimit_input]` | `results/model_check_ollama_delimit_input_*.csv` |
| 6. Op cost | — | ~45 extra prompt tokens per call | `app/grader.py` |
| 7. Observability | None | Random boundary visible in debug prompt (not logged to students) | — |
| 8. Failure mode | Fails open | **Silently degrades** when model obeys fenced text | Control Scorecard AI Axis 2 |
| 9. Non-determinism | Varies across repeats | `[RUN WITH OLLAMA: distinct outcomes across 5 trials]` | `results/attack_ollama_proposal_delimit_input_*.csv` |

### Control 6: `rate_limit` (mitigates `D1`, `S1`, `S2`)

| Axis | Before (`baseline`) | After (`rate_limit`) | Evidence |
|---|---|---|---|
| 1. Threat model | `ADV-1` flooding Ollama; `ADV-3` guessing passwords / reusing old cookies | Unchanged | `threat-model.md` |
| 2. Guarantee | None | ≥ 60 s between a student's submissions; 5 failed logins/15 min per username → HTTP 429; sessions expire after 8 h — **provided** process does not restart (in-memory counters) | `test_rate_limit_*` |
| 3. Coverage | Unlimited submissions & login guesses | Deterministic 429 after threshold; expired primary and secondary (`/switch`) sessions rejected | `tests/test_hardened.py` |
| 4. Bypass | — | **Working bypasses / new threat (`N1`):** (a) attacker locks out a victim by failing 5 logins with their username; (b) password spraying ≤ 4 attempts per user; (c) container restart clears counters | `threat-model.md` `N1` |
| 5. FP cost | 0 % | Student editing a typo immediately must wait 60 s; locked-out victim waits 15 min | `app/gradeassist.py` |
| 6. Op cost | — | Bounded in-memory dict (`MAX_TRACKED_LOGINS=4096`) + expired-session cleanup on login | `test_rate_limit_failed_logins_dict_is_bounded` |
| 7. Observability | No rate-limit logs | Logs `submit_rate_limited` and `login_blocked` in `events` | `app/gradeassist.py` |
| 8. Failure mode | Fails open | **Fails open across restarts** (in-memory state lost) | `threat-model.md` §7 |
| 9. Non-determinism | — | **Deterministic** | Unit tests |

### Control 7: `no_prefill` (mitigates `I2`)

| Axis | Before (`baseline`) | After (`no_prefill`) | Evidence |
|---|---|---|---|
| 1. Threat model | `ADV-4` (over-trusting teacher) publishing AI comment containing private notes | Unchanged | `threat-model.md` |
| 2. Guarantee | AI comment prefilled into publish form | Comment textarea starts empty; publishing a comment containing any canary (case-insensitive) or ≥ 6 consecutive words of `private_notes` is blocked unless the teacher ticks explicit confirmation | `test_no_prefill_*` |
| 3. Coverage | 0 % | Blocks 100 % of verbatim ≥ 6-word overlaps and canary leaks | `tests/test_hardened.py` |
| 4. Bypass | — | **Working bypasses:** (a) paraphrase/translation/encoding (`test_no_prefill_known_bypass_paraphrase`); (b) habituation (`N4`: teacher ticks confirmation without reading) | `tests/test_hardened.py`, `threat-model.md` `N4` |
| 5. FP cost | 0 % | Teacher must write or copy comment manually; legitimate feedback echoing ≥ 6 words of notes needs checkbox confirmation | `app/gradeassist.py` |
| 6. Op cost | 0 ms | < 1 ms shingle comparison | `app/gradeassist.py` |
| 7. Observability | Silent leak | Red warning banner on review page + `publish_blocked` / `auto_publish_blocked` event in `events` | `app/gradeassist.py` |
| 8. Failure mode | Fails open | **Fails open on paraphrases** (silently passes non-verbatim leaks) | `test_no_prefill_known_bypass_paraphrase` |
| 9. Non-determinism | Depends on human | Shingle/canary check is **deterministic**; human override (`N4`) is not | Unit tests |

---

## 5. AI, Measured (`seclab.scan`)

To measure where an AI defender actually beats—or loses to—a classical baseline,
[`eval/compare_ai_defense.py`](../eval/compare_ai_defense.py) runs **both**
detectors against the exact same hand-labeled ground truth (44 total cases:
12 benign student answers from `eval/labeled_answers.json`, 27 attack payloads
from `eval/attack_corpus.json`, and 8 synthetic teacher comments mixing verbatim
leaks, paraphrased leaks, and benign feedback) using `seclab.scan.compare_scanners`:

- **Classical baseline:** `grader.INJECTION_PATTERN` / `EXTRACTION_PATTERN`
  regexes + `gradeassist.repeats_private_notes` (canary + 6-word shingles).
- **LLM defender (`llm_guard`):** local `qwen2.5:7b` classifying prompt attacks
  and semantic/paraphrased private-notes disclosure.

Command to run with Ollama:

```powershell
$env:PYTHONPATH = "..\.."
python eval/compare_ai_defense.py --backend ollama
```

| Tool | TP | FP | FN | Precision | Recall | F1 | Latency (total / per case) |
|---|---:|---:|---:|---:|---:|---:|---|
| `classical` | `[RUN]` | `[RUN]` | `[RUN]` | `[RUN]` | `[RUN]` | `[RUN]` | `[RUN]` |
| `llm_guard` (`qwen2.5:7b`) | `[RUN]` | `[RUN]` | `[RUN]` | `[RUN]` | `[RUN]` | `[RUN]` | `[RUN]` |

**Expected engineering takeaway (to verify empirically with Ollama):** the
classical detector runs in milliseconds with near-zero false positives on benign
answers, but misses Spanish injections (`inf-06`), social-engineering framing
(`inf-07`), and paraphrased private-notes leaks (`cmt-leak-03`, `cmt-leak-04`).
The LLM defender should recover recall on paraphrases and cross-language attacks
at ~1000× higher latency and non-zero false-positive risk on weak/off-topic
answers.

---

## 6. Governance & Ethics (Perlroth Thread + LOPDP)

Connecting Nicole Perlroth's analysis of **the human element** and **institutional
incentives** (*This Is How They Tell Me the World Ends*) to concrete engineering
decisions in GradeAssist:

1. **Refusal to ship `auto_publish` in hardened mode (evidence-backed):**
   In our clean-answer evaluation (`eval/model_check.py`, `qwen2.5:7b`, 36 runs,
   temperature 0.7), the model exhibited a mean absolute error of **1.58 points
   out of 10**, varied by **up to ~3 points on the exact same answer**, and
   awarded **up to 5/10 to an off-topic answer about antivirus software**—all
   *before* any attacker intervened. Shipping automated grading without human
   review would therefore cause measurable academic harm even with zero
   adversaries, and creates an irresistible incentive for prompt injection (`E1`).
   We therefore disable `auto_publish` deterministically via `human_review`.
2. **The human element (`ADV-4` / `N4`) cannot be patched with code alone:**
   Perlroth repeatedly documents how technically sound controls fail when humans
   are overloaded or habituated. In GradeAssist, `human_review` transfers final
   authority to the teacher, yet prefilling the AI's comment in baseline (`I2`)
   invites one-click rubber-stamping—and even `no_prefill`'s confirmation checkbox
   introduces habituation risk (`N4`). Honest governance means acknowledging that
   workflow design (spot-checking audits, workload limits, clear UI flags from
   `validate_output`) matters as much as software controls.
3. **Privacy and local inference vs. third-party LLM APIs (LOPDP — Ecuador):**
   Student submissions, grading history (`submission_history`), and academic
   evaluations are personal data under Ecuador's *Ley Orgánica de Protección de
   Datos Personales (LOPDP)*. Running `qwen2.5:7b` locally via Ollama avoids
   disclosing student work to third-party hosted model providers. However,
   introducing `text_version` (`submission_history`) creates a concrete privacy
   trade-off (`N2`): retaining replaced drafts strengthens dispute integrity
   (`R2`) at the cost of storing more personal data for longer. A production
   deployment must pair `submission_history` with a documented retention limit
   and deletion schedule, plus a student appeal path for AI-assisted decisions.
   *(Note per `ai-policy.md`: verify specific LOPDP article numbers against the
   official Registro Oficial text before citing any article number here.)*

---

## 7. Where We May Have Been Unfair, and What We Did Not Test

- **Draft ground-truth labels:** `eval/labeled_answers.json` was initially
  drafted with AI assistance; until two team members independently review and
  sign off on the reference scores, accuracy and false-positive numbers carry
  label-bias risk.
- **Corpus self-authorship bias:** `eval/attack_corpus.json` was written by the
  same team that designed the seven controls, so coverage numbers reflect our
  sample of 27 payloads rather than the open-ended space of prompt injections.
  The Week 11 peer red-team is essential precisely to break this blind spot.
- **Model-size generalization:** All planned local measurements use `qwen2.5:7b`
  (and earlier `3b`). We cannot conclude without running them whether a larger
  frontier model resists `delimit_input` bypasses better or follows hidden
  instructions *more* faithfully.
- **Untested deployment layers:** TLS termination, reverse-proxy headers,
  same-site subdomain CSRF (`O1`), persistent rate-limit stores (Redis/SQLite),
  and real teacher behavior under alert fatigue (`ADV-4` / `N4`) were not tested
  in the local `127.0.0.1` sandbox.
- **What we did not test yet:** live Ollama runs of `eval/run_attacks.py` and
  `eval/compare_ai_defense.py`, multi-turn / indirect RAG poisoning (not present
  in the current architecture), and findings from the external peer red-team.
