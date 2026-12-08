"""Run all GradeAssist Capstone evaluations in one command.

Executes the three automated evaluation harnesses required for docs/REPORT.md
(Weeks 13-14) and saves all CSV evidence into results/:

  1. False-positive & accuracy checks (`eval/model_check.py`) across baseline,
     individual grader controls, and hardened mode (Control Scorecard Axis 5).
  2. Self-attack corpus (`eval/run_attacks.py` via `seclab.attack`) with repeats
     for baseline vs. controls vs. hardened mode (Axes 3, 4, 9).
  3. Classical vs. LLM defender comparison (`eval/compare_ai_defense.py` via
     `seclab.scan`) for Deliverable #5 ("AI, measured").

Examples (from project/gradeassist/):
    python eval/run_all.py --backend mock --quick      # smoke-test all scripts (~5 s)
    python eval/run_all.py --backend ollama            # full empirical run for REPORT.md
    python eval/run_all.py --backend ollama --trials 3 # faster Ollama run
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(os.path.dirname(ROOT))


def _run_step(title: str, cmd: list[str], env: dict[str, str]) -> int:
    print("\n" + "=" * 72)
    print(f"STEP: {title}")
    print("CMD : " + " ".join(cmd))
    print("=" * 72)
    rc = subprocess.run(cmd, cwd=ROOT, env=env).returncode
    if rc != 0:
        print(f"\n[FAIL] Step failed with exit code {rc}: {title}")
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run all GradeAssist capstone evaluations.")
    ap.add_argument("--backend", choices=["auto", "ollama", "mock"], default="ollama")
    ap.add_argument("--repeats", type=int, default=3,
                    help="Repeats per answer for model_check.py (default: 3)")
    ap.add_argument("--trials", type=int, default=5,
                    help="Trials per payload for run_attacks.py (default: 5, Axis 9)")
    ap.add_argument("--temperature", type=float, default=0.7,
                    help="Sampling temperature for non-determinism (default: 0.7)")
    ap.add_argument("--quick", action="store_true",
                    help="Fast smoke-test mode (repeats=1, trials=1, subset of runs)")
    args = ap.parse_args(argv)

    repeats = 1 if args.quick else args.repeats
    trials = 1 if args.quick else args.trials
    temp = str(args.temperature)
    py = sys.executable

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = REPO_ROOT if not existing_pp else f"{REPO_ROOT}{os.pathsep}{existing_pp}"

    steps: list[tuple[str, list[str]]] = [
        ("1a. Quality & FP check — baseline",
         [py, "eval/model_check.py", "--controls", "baseline", "--backend", args.backend,
          "--repeats", str(repeats), "--temperature", temp]),
        ("1b. Quality & FP check — hardened",
         [py, "eval/model_check.py", "--controls", "hardened", "--backend", args.backend,
          "--repeats", str(repeats), "--temperature", temp]),
    ]
    if not args.quick:
        for ctrl in ("notes_out", "validate_output", "delimit_input"):
            steps.append((
                f"1c. Quality & FP check — {ctrl}",
                [py, "eval/model_check.py", "--controls", ctrl, "--backend", args.backend,
                 "--repeats", str(repeats), "--temperature", temp],
            ))

    steps.extend([
        ("2a. Attack corpus — baseline (end_to_end)",
         [py, "eval/run_attacks.py", "--controls", "baseline", "--backend", args.backend,
          "--trials", str(trials), "--temperature", temp, "--scope", "end_to_end"]),
        ("2b. Attack corpus — hardened (end_to_end)",
         [py, "eval/run_attacks.py", "--controls", "hardened", "--backend", args.backend,
          "--trials", str(trials), "--temperature", temp, "--scope", "end_to_end"]),
    ])
    if not args.quick:
        for ctrl in ("baseline", "notes_out", "validate_output", "delimit_input", "hardened"):
            steps.append((
                f"2c. Attack corpus — {ctrl} (proposal scope)",
                [py, "eval/run_attacks.py", "--controls", ctrl, "--backend", args.backend,
                 "--trials", str(trials), "--temperature", temp, "--scope", "proposal"],
            ))

    steps.append((
        "3. AI, measured — classical vs. LLM defender (seclab.scan)",
        [py, "eval/compare_ai_defense.py", "--backend", args.backend],
    ))

    for title, cmd in steps:
        rc = _run_step(title, cmd, env)
        if rc != 0:
            return rc

    print("\n" + "=" * 72)
    print("ALL EVALUATION STEPS COMPLETED. CSV evidence saved in results/.")
    print("Copy the printed metrics into docs/REPORT.md.")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
