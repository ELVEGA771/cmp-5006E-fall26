"""Which hardening controls are active.

Each control can be switched on by itself, so every one gets its own
before/after Control Scorecard. Numbers refer to threat-model.md §5.

    GRADEASSIST_MODE=baseline        no controls (default; the "before")
    GRADEASSIST_MODE=hardened        every control
    GRADEASSIST_CONTROLS=human_review,notes_out    exactly these (overrides MODE)

Read at call time through `on(name)`, so tests and measurement scripts can
change the set with `set_active(...)` without re-importing anything.
"""

from __future__ import annotations

import os

ALL = {
    "human_review":    "1 · Only a teacher action publishes; auto-publish is disabled",
    "notes_out":       "2 · Private notes never enter the prompt",
    "validate_output": "3 · Clamp scores, drop repeated criteria, zero scores without a quote found in the answer",
    "text_version":    "4 · Publish only if the text is unchanged since review; keep submission history",
    "delimit_input":   "5 · Student text is fenced with a random boundary and declared as data",
    "rate_limit":      "6 · Submission and login rate limits; sessions expire",
    "no_prefill":      "7 · AI comment is not prefilled; comments that repeat private notes are flagged",
}

_active: set[str] = set()


def _from_env() -> set[str]:
    explicit = os.environ.get("GRADEASSIST_CONTROLS")
    if explicit is not None:
        names = {c.strip() for c in explicit.split(",") if c.strip()}
    elif os.environ.get("GRADEASSIST_MODE", "baseline") == "hardened":
        names = set(ALL)
    else:
        names = set()
    unknown = names - set(ALL)
    if unknown:
        raise ValueError(f"unknown control(s): {', '.join(sorted(unknown))}; "
                         f"valid: {', '.join(sorted(ALL))}")
    return names


def set_active(names) -> None:
    names = set(names)
    unknown = names - set(ALL)
    if unknown:
        raise ValueError(f"unknown control(s): {', '.join(sorted(unknown))}")
    _active.clear()
    _active.update(names)


def on(name: str) -> bool:
    if name not in ALL:
        raise KeyError(name)
    return name in _active


def active() -> list[str]:
    return sorted(_active)


def mode_label() -> str:
    if not _active:
        return "baseline"
    if _active == set(ALL):
        return "hardened"
    return "custom: " + ",".join(sorted(_active))


set_active(_from_env())
