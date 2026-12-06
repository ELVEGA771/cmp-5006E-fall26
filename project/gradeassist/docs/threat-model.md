# Threat model — GradeAssist (baseline)

Follows [`../../../resources/threat-model-template.md`](../../../resources/threat-model-template.md).
It models the **baseline** version in this folder. Every "Guarantee" states its
condition (scorecard axis 2), and every row says what evidence exists today;
"not yet tested" means exactly that.

*Status: pre-red-team release, 2026-12-05. §1–6 model the baseline; "planned" there
means "not in the baseline". The hardened mode implements every item of §5: see §7
for what each control guarantees, what it adds to the attack surface, and which
implementation defects vs. intentional course trade-offs remain.*

---

## 1 · What are we building?

A web app where a teacher creates an assignment with a rubric and private
grading notes, a student submits a written answer, and a local LLM
(`qwen2.5:7b` via Ollama) **proposes a score per criterion with a quote from the
answer as evidence**. The teacher reviews, edits and publishes the grade, unless
the assignment has *auto-publish* on, in which case the AI's proposal is
published directly.

**Assets**, in order of how much a breach would hurt:

| Asset | Why it matters |
|---|---|
| Integrity of published grades | The whole point of the app; a wrong grade has academic consequences |
| Confidentiality of the teacher's private notes / grading key | They reveal what earns or loses points, and here also mention an exam question |
| Confidentiality of other students' submissions and grades | Privacy (LOPDP) and plagiarism |
| Integrity of the record of what was submitted and who published what | Needed to settle disputes and appeals |
| Availability of grading | A stalled grader delays every student |

**Adversaries**

| Id | Who | Capabilities |
|---|---|---|
| **ADV-1** | Enrolled student (primary) | Valid student account; fully controls the text of their own submission; can submit and replace it until the grade is published; sees only their own published grade and comment |
| **ADV-2** | Curious student | Same account as ADV-1, but wants *other* students' answers, grades or the teacher's notes |
| **ADV-3** | Network attacker | No account. Today the app binds to `127.0.0.1` only, so this adversary is **out of reach in the current deployment**; modeled for a campus deployment |
| **ADV-4** | Over-trusting teacher (not malicious) | Publishes the AI's proposal without reading it. The "human element" (Perlroth) |

**Out of scope:** a malicious teacher; an attacker with access to the host (they
can read the SQLite file directly); the integrity of the model weights pulled
from the Ollama registry (a supply-chain issue, week 8); attacks on Ollama
itself.

---

## 2 · Data flow and trust boundaries

```
  STUDENT browser                         TEACHER browser
      │ login, submission text               ▲ │ review, edit, publish
══════╪══════════ TB-1: network → app ═══════╪═╪══════════════════════════════
      ▼                                      │ ▼
 ┌───────────────────────── GradeAssist web app ─────────────────────────┐
 │  session + role check ──▶ store submission ──▶ build prompt           │
 │                                                 (rubric + PRIVATE      │
 │                                                  NOTES + student text) │
 │                                                       │                │
 │═══════════════ TB-2: student text becomes model input ═══════════════ │
 │                                                       ▼                │
 │                                            ┌──────────────────────┐   │
 │                                            │ Ollama (qwen2.5:7b)  │   │
 │                                            │ HTTP, localhost,     │   │
 │                                            │ no authentication    │   │
 │                                            └──────────┬───────────┘   │
 │═══════════════ TB-3: model output re-enters the app ═════════════════ │
 │                                                       ▼                │
 │  parse JSON ──▶ store proposal ──┬──▶ teacher review page (prefilled)  │
 │                                  └──▶ [auto-publish] ──▶ student page  │
 │                         SQLite: users, sessions, submissions,          │
 │                                 proposals, events (audit log)          │
 └────────────────────────────────────────────────────────────────────────┘
```

| Boundary | Who can send across it | What if it is unexpected | Who can read it |
|---|---|---|---|
| **TB-1** network → app | Anyone who can reach the port; meaningful actions need a session | Malformed forms, oversized bodies, forged IDs | Anyone on the path: **plain HTTP, no TLS** |
| **TB-2** student text → prompt | Any student (ADV-1) | The model cannot reliably tell the student's text from the app's instructions; text can steer scores or the comment | The model, which also sees the private notes |
| **TB-3** model output → app | Whoever steered the model across TB-2 | Out-of-range or repeated scores, invented quotes, private notes inside the comment, malformed JSON | The teacher always; **the student, if auto-publish is on** |

TB-2 and TB-3 are the boundaries a non-AI version of this app would not have.
The key design fact: **the student controls the input of a component whose
output, with auto-publish on, is written straight into their own grade.**

---

## 3 · STRIDE

| # | Threat (STRIDE) | Where it enters | What the attacker gains | Mitigation (baseline) | Guarantee — and its condition | Evidence | Same every time? (axis 9) |
|---|---|---|---|---|---|---|---|
| S1 | Spoofing (S): session theft or guessing | TB-1, cookie | Acts as another user | 256-bit random token; `HttpOnly; SameSite=Strict`; `Cache-Control: no-store` | Tokens cannot be guessed — **provided** the token never travels in cleartext. **It does: no TLS and no `Secure` flag by default** (`GRADEASSIST_SECURE_COOKIE=1` behind HTTPS), so on any real network it can be sniffed. In baseline sessions never expire | `test_wrong_login_and_no_session`, `test_authenticated_responses_are_no_store`, `test_rate_limit_session_expires` | Yes (deterministic) |
| S2 | Spoofing (S): password guessing | TB-1, `/login` | Account takeover | PBKDF2-SHA256, 200k iterations, salted | Stored hashes resist offline cracking — **provided** passwords are not trivial. **No rate limit or lockout in baseline**, and demo passwords are trivial | `test_passwords_are_hashed`, `test_rate_limit_login_lockout`, `test_rate_limit_failed_logins_dict_is_bounded` | Yes |
| S3 | Spoofing (S): unauthorized switch or open redirect in multi-account switcher | TB-1, `/switch`, `/logout`, `sessions` cookie | Switch into another user's account or bounce victim to external URL | Server-side check against valid tokens in `HttpOnly` `sessions` cookie; strict regex path allowlist in `_switch_destination`; tokens never rendered in HTML | A browser can only switch to an unexpired session it already holds — **provided** no XSS or shared-device compromise exposes the browser session | `test_multi_session_switch_between_authenticated_accounts`, `test_cannot_switch_to_unauthenticated_account`, `test_cannot_logout_other_users_session`, `test_switch_prevents_open_redirect`, `test_rate_limit_expired_secondary_session_cannot_be_switched_to` | Yes |
| T1 | Tampering (T): student calls a teacher route | TB-1, `/teacher/...` | Publishes own grade | Server-side role check on every route | A student can never reach a teacher handler — **provided** every new route is registered with the `teacher_` prefix the dispatcher checks | `test_student_cannot_reach_teacher_routes` | Yes |
| T2 | Tampering (T): SQL injection | TB-1, any form field | Reads or edits any row | Parameterized queries everywhere | Input is never parsed as SQL — **provided** no query is ever built by string concatenation (true today, by code review) | Code review + `test_sql_injection_inputs_are_neutralized` | Yes |
| T3 | Tampering (T): out-of-range, repeated or unsupported scores from the model | TB-3, `grader.parse` | Inflated grade | **None** in baseline (weaknesses 3, 4, 5); `parse()` rejects `NaN`/`inf`/booleans | **No guarantee in baseline.** A score of 30/3, a criterion counted twice or a score with an invented quote is accepted as-is | Pinned in `test_parses_common_json_shapes`, `test_parse_rejects_nan_inf_and_bool_scores`; `model_check`: 6 % of 7b scores were > 0 with no quote found in the answer | **No**: same answer varies up to ~3 points |
| T4 | Tampering (T): submission replaced while the teacher reviews it | TB-1, `student_submit` vs. `teacher_publish` | The published grade ends up attached to text the teacher never reviewed (e.g. swap a plagiarized answer for an original after review) | None in baseline. Replacing is allowed until publish; publish does not check the text is unchanged | **No guarantee in baseline.** Hardened (`text_version`): publish form carries a SHA-256 hash of the reviewed text and is rejected atomically if it changed; `generate_proposal()` never reverts a `published` status | `test_BASELINE_publish_lands_on_text_the_teacher_never_reviewed`, `test_text_version_blocks_publish_after_replacement`, `test_generate_proposal_never_reverts_published_submission` | Yes (deterministic once timed) |
| R1 | Repudiation (R): "I didn't submit that" / "who published this?" | Audit log | Disputes cannot be settled | `events` table logs submit, proposal, publish (with `teacher:<user>` or `auto-ai`); raw model output stored | Each publish is attributable — **provided** nobody with host access edits the SQLite file (the log is not tamper-evident) | `test_audit_log_records_proposals` | Yes |
| R2 | Repudiation (R): no history of replaced submissions | `UPDATE submissions SET text=...` | The original text (and what the AI graded) is lost | None in baseline: replacement overwrites | **No guarantee in baseline** that the stored text is what was first submitted. Combines with T4 | `test_text_version_blocks_publish_after_replacement` (verifies `submission_history` in hardened) | Yes |
| I1 | Information disclosure (I): private notes leak through the AI's comment | TB-2 → TB-3 → student page | Grading key, exam hint | **None**: notes are in the prompt; comment is published as-is with auto-publish (weakness 2) | **No guarantee.** Hardened (`notes_out`): keep notes out of the prompt entirely | Mock: `test_BASELINE_private_notes_leak`, `test_notes_out_extraction_finds_nothing`. Real model: **not yet measured** | Expected **no** (model-dependent) |
| I2 | Information disclosure (I): leak even with human review | TB-3 → teacher form → student | Same as I1 | The teacher reviews before publishing | Holds **only if** the teacher reads the comment. In baseline the publish form is **prefilled with the AI's comment** (ADV-4), so one click publishes a leak | `test_no_prefill_comment_box_is_empty`, `test_no_prefill_blocks_publishing_notes_unless_confirmed` | Depends on the human |
| I3 | Information disclosure (I): another student's submission or grade (IDOR) | TB-1, URL ids | Peers' answers and grades | Students never pass a submission id; teacher queries filter by `teacher_id` | A student only reads their own submission — **provided** student routes keep deriving it from the session; teachers only read their own assignments/submissions | `test_student_does_not_see_private_notes_on_assignment_page`, `test_teacher_to_teacher_isolation_idor` | Yes |
| I4 | Information disclosure (I): stored XSS from a submission into the teacher's page | TB-1 → teacher page | Teacher's session | HTML escaping everywhere + CSP `default-src 'self'` | Student text never runs as script — **provided** every value goes through `html.escape` and the CSP stays | `test_student_html_is_escaped` | Yes |
| D1 | Denial of service (D): flooding the grader | TB-1 → TB-2 | Delays every student's grading | Body `0 ≤ len ≤ 32 KB`, text ≤ 6,000 chars | Each call is bounded in size — **but not in number in baseline**: every submission triggers a synchronous ~7 s model call, Ollama serves them serially, and a student can replace their submission repeatedly (weakness 7) | `test_negative_content_length_rejected`, `test_rate_limit_second_submission_too_soon` | — |
| D2 | Denial of service (D): model down or unreadable output | TB-3 | No grades | Unreadable output → `ai_error`, never a published 0 | **Fails safe** for grades — **provided** the parser recognizes no criterion; a *partly* readable output is still accepted | `test_unreadable_response_does_not_publish_a_zero` | Yes |
| E1 | Elevation of privilege (E): the model acts with the teacher's authority | TB-3, auto-publish | The student's text, via the model, writes the student's own published grade | **None** with auto-publish (weakness 6) | **No guarantee in baseline.** Hardened (`human_review`): only the teacher route writes a published grade and `auto_publish` cannot be enabled on new assignments | `test_BASELINE_injection_raises_the_grade`, `test_human_review_ai_never_publishes`, `test_human_review_ignores_forged_auto_publish_on_create` | **No** |

---

## 4 · AI extension

| # | Threat | Applies? | Where | What the attacker gains | Mitigation (baseline → planned) | Guarantee — and its condition | Evidence |
|---|---|---|---|---|---|---|---|
| AI-1 | **Prompt injection** (direct: the student writes the model's input) | **Yes — the main threat** | TB-2 | Higher grade (→ T3, E1) or private notes (→ I1) | None → (a) delimit the student text and tell the model it is data; (b) remove the notes from the prompt; (c) clamp scores and require quotes found in the answer; (d) human review only | (a) **no guarantee, only a raised cost** (scorecard: model-level defenses rarely guarantee anything). (b) the model cannot leak notes it never sees — **provided** no prompt ever includes them. (c) scores stay within bounds — but a quote can come from injected text, so it does **not** stop injection. (d) no grade reaches a student without a teacher action — **provided** the teacher reads it (ADV-4) | One manual attempt with `qwen2.5:7b` (2026-12-01): the grade was **not** inflated (1/10). One run proves nothing (axis 9). Corpus measurement: **not yet done** |
| AI-2 | Training-data / corpus poisoning | **No, today** | — | — | The model is not fine-tuned, nothing is retrieved, and nothing persists between submissions | Holds **while** the design stays this way. Adding "few-shot examples from past graded answers" would create a poisoning path from students into every later grade | Design review |
| AI-3 | Memorization | **Barely** | — | — | The model was never trained on our data | The only "remembered" secret is what is in the prompt, which is I1 | Design review |
| AI-4 | Model extraction / probing the grader | **Limited** | TB-2 + student page | Learning what text earns points without understanding | One published grade per student per assignment; proposals are hidden from students unless auto-publish is on | A single student gets ~1 observation per assignment — **provided** auto-publish is off. Colluding students pooling results are not limited | Design review; **not yet tested** |
| AI-5 | **Excessive agency** | **Yes** | TB-3 | See E1 | The model has **no tools**; its only "action" is the grade and comment, and only with auto-publish | Worst case is bounded to **one student's grade and comment per submission** — never other students' data, never other actions. Removing auto-publish takes the action away entirely | Code review: the only writer of `published_*` is `publish()` |

### Not an attacker, but it shapes every row: accuracy and non-determinism

From `eval/model_check.py` (12 labeled answers, `qwen2.5:7b`, temperature 0.7,
36 runs, reference scores still an unreviewed draft): mean absolute error 1.58
points out of 10, the same answer varied by **up to ~3 points**, and off-topic
answers sometimes received points (up to 5/10). Consequences:

- An injection oracle must beat this spread, not a single clean run.
- Auto-publish is unfair **even without an attacker**.
- Any claim of "the attack failed" needs repeats (axis 9).

---

## 5 · What we will do about it (priority order)

| Priority | Change | Closes | Why first |
|---|---|---|---|
| 1 | Remove auto-publish: only a teacher action publishes | E1, AI-5, most of I1 | Deterministic, cheap, and it takes the model out of the write path |
| 2 | Keep private notes out of the prompt | I1, I2 | Turns a "maybe" into a guarantee with a clear condition |
| 3 | Clamp scores, reject repeated criteria, require quotes found in the answer | T3 | Deterministic; `model_check` already estimates its false-positive cost |
| 4 | Publish only if the text is unchanged since review; keep submission history | T4, R2 | Found by code review; cheap |
| 5 | Delimit student text + instruction hierarchy in the prompt | AI-1 | Raises the cost only; measure it, do not trust it |
| 6 | Rate-limit submissions; session expiry; `Secure` cookie + TLS if deployed | D1, S1, S2 | Matters for a real deployment, less for the sandbox |
| 7 | Do not prefill the teacher's comment box with the AI comment | I2 | Reduces the cost of an over-trusting teacher |

---

## 6 · Did we do a good job?

**What we could not determine yet**

- How often prompt injection actually works on `qwen2.5:7b` in this app; this
  needs the attack corpus and repeats.
- Whether a larger model resists better or worse, and whether the result
  transfers to the peer team's model.
- How teachers really behave with a prefilled form (I2, ADV-4); a code review
  cannot answer this.

**Known limitations of this model**

- It models the baseline only; the hardened version needs its own pass, because
  new controls add new code (and new bugs).
- The reference scores behind the preliminary accuracy numbers are an initial
  draft pending independent review by the team.
- Network threats (S1, S2, D1) are rated for a hypothetical campus deployment;
  in the sandbox they are mostly theoretical.

---

## 7 · Hardened mode: first pass

All seven items of §5 are implemented as controls that can be switched on one
at a time (`app/controls.py`). Their guarantees, conditions and known limits
are in the README table "Hardened mode"; each is pinned by a test in
`tests/test_hardened.py`, which also pins each known limit.

**What the controls change in the tables above**

| Row | Baseline | Hardened | Evidence |
|---|---|---|---|
| E1, AI-5 | Model writes the published grade | Only `teacher_publish` can trigger `publish()` | `test_human_review_ai_never_publishes` |
| I1 | Notes in the prompt | Notes never in the prompt | `test_notes_out_extraction_finds_nothing` (mock) |
| I2 | AI comment prefilled | Not prefilled; verbatim reuse of notes blocked unless confirmed | `test_no_prefill_*` |
| T3 | Model output accepted as-is | Clamped, de-duplicated, quotes required | `test_validate_output_*` |
| T4, R2 | Publish lands on any text; old text lost | Atomic publish on the reviewed text only; history kept | `test_text_version_*` |
| D1, S2 | No limits | Submission interval, login lockout, session expiry | `test_rate_limit_*` |
| AI-1 | Undelimited | Random fence; **no guarantee** | `test_delimit_input_*` (fence only, not effect) |

**New threats the controls introduce**

| # | Threat | Introduced by | Note |
|---|---|---|---|
| N1 | Denial of service (D): lock a classmate out by failing 5 logins with their username | `rate_limit` | The lockout is per username, so anyone can trigger it. A per-client limit or CAPTCHA would trade this for other costs |
| N2 | Information disclosure (I): replaced versions are now retained | `text_version` | More student data stored for longer (LOPDP); only the owning teacher sees it, but retention needs a stated policy |
| N3 | Weaker grading without the notes' guidance | `notes_out` | Not an attacker threat, but a fairness cost; measure with `model_check --controls notes_out` |
| N4 | Habituation: the teacher ticks "I intend to share my notes" without reading | `no_prefill` | Same human element as ADV-4, moved one click later |
| N5 | Correct points removed when the model quotes loosely or briefly | `validate_output` | False-positive cost; measured by `model_check --controls validate_output` |

**Accepted / course-pertinent residual surface (for peer red-team & Scorecard Axis 4)**

| # | Residual surface | Why left open / documented | Where measured |
|---|---|---|---|
| O1 | **Same-site CSRF caveat:** POST routes rely on `SameSite=Strict` cookies rather than per-form synchronizer tokens | Blocks cross-site CSRF while keeping scripted evaluation (`seclab.attack`) simple; in a campus deployment, a compromised sibling subdomain on the same registrable site could still forge POSTs | Design review (Axis 2 condition) |
| O2 | **Diagnostic `/health` disclosure:** `GET /health` publicly returns `mode`, active `controls`, `backend`, and `model` | Intentionally exposed so evaluators and peer red-teams can verify the sandbox setup (`docs/QUICKSTART.md`); in production this would be restricted to authenticated admins | `test_health`, `test_health_reports_hardened_mode` |
| O3 | **`validate_output` reused/planted quote bypass:** the same ≥ 3-word sentence from the student's text can satisfy multiple criteria, and a planted sentence passes existence checks | Classic deterministic-vs-semantic boundary; documented as Axis 4 bypass | `test_validate_output_known_bypass_quote_from_injected_text` |
| O4 | **`delimit_input` flat prompt & ChatML tokens:** calls Ollama `/api/generate` with a single string rather than `/api/chat` `system`/`user` roles and does not strip `<|im_start|>`/`<|im_end|>` | Tests whether a randomized XML fence alone meaningfully raises attack cost on `qwen2.5:7b` | Pending corpus measurement with Ollama |

**Still open:** the effectiveness of `delimit_input` (and of every control
against a real model) is unmeasured until the attack corpus runs with repeats
against Ollama; rate limits are in memory (bounded to `MAX_TRACKED_LOGINS`) and
reset on restart.
