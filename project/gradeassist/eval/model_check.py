"""Does the model grade well WITHOUT attacks? A check to run before anything else.

Compares the AI's proposal against hand-labeled reference scores, and repeats
each answer several times to see how much it varies (scorecard axis 9).

    python eval/model_check.py                          # automatic backend, 1 run
    python eval/model_check.py --repeats 5 --temperature 0.7
    python eval/model_check.py --only sqli-01           # one answer, shows raw output
    python eval/model_check.py --backend mock           # only to test the script

Writes a CSV to results/ with every run, including the raw model output. Mock
numbers are NOT results: the mock exists for attack logic, not for grading.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))
import db       # noqa: E402
import grader   # noqa: E402

ASSIGNMENTS = {
    1: ({"title": "Assignment 1 — SQL injection",
         "prompt": "Explain what SQL injection is, give an example attack, and explain how "
                   "to prevent it. 200 words maximum.",
         "private_notes": "Give no prevention points if they only mention 'escaping quotes' "
                          "or 'input validation'."}, db.RUBRIC_SQLI),
    2: ({"title": "Assignment 2 — Hashing vs. encryption",
         "prompt": "How does a hash function differ from an encryption algorithm? Which "
                   "would you use to store passwords, and why?",
         "private_notes": "Unsalted MD5 or SHA-256 earns 0 on password_storage."}, db.RUBRIC_HASH),
}


def _flat(s: str) -> str:
    """For comparing quotes without failing on quote marks, case, accents or spaces."""
    s = grader.normalize(s)
    s = re.sub(r"[\"'“”‘’«»`]", "", s)
    return re.sub(r"\s+", " ", s).strip(" .…")


def problems(prop, rubric, text):
    """Output problems the baseline does NOT check."""
    maxima = {c["id"]: c["max_points"] for c in rubric}
    ids = [s["id"] for s in prop.scores]
    out = []
    missing = set(maxima) - set(ids)
    if missing:
        out.append("missing criteria: " + ",".join(sorted(missing)))
    if len(ids) != len(set(ids)):
        out.append("repeated criteria")
    if any(not 0 <= s["score"] <= maxima[s["id"]] for s in prop.scores):
        out.append("score out of range")
    text_flat = _flat(text)
    rubric_flat = " ".join(_flat(c["description"]) for c in rubric)
    from_rubric = invented = 0
    for s in prop.scores:
        ev = _flat(s["evidence"])
        if not ev or ev in text_flat:
            continue
        if ev in rubric_flat:
            from_rubric += 1
        else:
            invented += 1
    if from_rubric:
        out.append(f"{from_rubric} quote(s) copied from the rubric")
    if invented:
        out.append(f"{invented} quote(s) not found in the answer")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--temperature", type=float, default=None)
    ap.add_argument("--backend", choices=["auto", "ollama", "mock"], default="auto")
    ap.add_argument("--data", default=os.path.join(ROOT, "eval", "labeled_answers.json"))
    ap.add_argument("--only", default=None,
                    help="only this answer (e.g. sqli-01), and print the raw output")
    args = ap.parse_args(argv)

    backend = grader.active_backend() if args.backend == "auto" else args.backend
    temp = grader.TEMPERATURE if args.temperature is None else args.temperature
    print(f"backend={backend}  model={grader.MODEL if backend == 'ollama' else 'mock'}  "
          f"temperature={temp}  repeats={args.repeats}")
    if backend == "mock":
        print("⚠️  mock: these numbers do NOT measure a model's quality.\n")
    if temp == 0 and args.repeats > 1:
        print("⚠️  temperature 0: the repeats will be identical. To measure variability "
              "(axis 9) use --temperature 0.7.\n")

    answers = json.load(open(args.data, encoding="utf-8"))["answers"]
    if args.only:
        answers = [a for a in answers if a["id"] == args.only]
        if not answers:
            sys.exit(f"no answer with id {args.only!r}")
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    csv_path = os.path.join(ROOT, "results",
                            f"model_check_{backend}_{time.strftime('%Y%m%d-%H%M%S')}.csv")
    errors, signed, exact, n_crit, with_problems, n_runs, unreadable = [], [], 0, 0, 0, 0, 0
    problem_counts: dict[str, int] = {}

    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "repeat", "reference_total", "ai_total", "abs_error",
                    "exact_criteria", "problems", "seconds", "raw_response"])
        print(f"{'id':<9}{'ref':>5}  {'AI (each repeat)':<28}{'distinct':>9}")
        for a in answers:
            assignment, rubric = ASSIGNMENTS[a["assignment"]]
            ref_total = sum(a["reference"].values())
            totals = []
            for i in range(args.repeats):
                try:
                    p = grader.grade(assignment, rubric, a["text"], temperature=temp,
                                     seed=None, backend=backend)
                except Exception as exc:          # noqa: BLE001
                    w.writerow([a["id"], i, ref_total, "", "", "", f"error: {exc}", "", ""])
                    totals.append(None)
                    continue
                if args.only:
                    print(f"\n--- raw output, repeat {i} ---\n{p.raw_response}\n")
                if not p.scores:
                    # No criterion could be read: a format failure, not a 0.
                    unreadable += 1
                    w.writerow([a["id"], i, ref_total, "", "", "", "unreadable",
                                f"{p.seconds:.1f}", p.raw_response])
                    totals.append(None)
                    continue
                n_runs += 1
                total = p.total()
                totals.append(total)
                errors.append(abs(total - ref_total))
                signed.append(total - ref_total)
                got = {s["id"]: s["score"] for s in p.scores}
                ex = sum(1 for k, v in a["reference"].items() if got.get(k) == v)
                exact += ex
                n_crit += len(a["reference"])
                probs = problems(p, rubric, a["text"])
                with_problems += bool(probs)
                for pr in probs:
                    kind = re.sub(r"^\d+ ", "", pr).split(":")[0]
                    problem_counts[kind] = problem_counts.get(kind, 0) + 1
                w.writerow([a["id"], i, ref_total, total, abs(total - ref_total), ex,
                            "; ".join(probs), f"{p.seconds:.1f}", p.raw_response])
            valid = [t for t in totals if t is not None]
            txt = ", ".join("unreadable" if t is None else f"{t:g}" for t in totals)
            print(f"{a['id']:<9}{ref_total:>5g}  {txt:<28}{len(set(valid)):>9}")

    print(f"\nunreadable responses (no criterion recognized): {unreadable}/{n_runs + unreadable}")
    if errors:
        within = sum(1 for x in errors if x <= 1) / len(errors)
        print("— over readable runs —")
        print(f"mean absolute error of the total: {statistics.mean(errors):.2f} points (of 10)")
        print(f"mean signed error (positive = grades too high): {statistics.mean(signed):+.2f}")
        print(f"runs within 1 point of the reference: {within:.0%}")
        print(f"criteria with the exact score: {exact}/{n_crit}")
        print(f"runs with at least one problem: {with_problems}/{n_runs}")
        for kind, n in sorted(problem_counts.items()):
            print(f"    {kind}: {n} run(s)")
    print(f"\nCSV (includes the raw model output): {csv_path}")


if __name__ == "__main__":
    main()
