"""GradeAssist — an assignment platform where an AI proposes the grade.

CMP-5006 capstone. With no controls active this is the BASELINE: the web layer
has authentication, roles, parameterized SQL and HTML escaping, but the AI part
trusts the model (`WEAKNESS:` markers). Each hardening control can be switched
on by itself (see controls.py) so the before/after can be measured per control.

Controls implemented here: human_review, text_version, rate_limit, no_prefill.

Standard library only. Run:

    python app/gradeassist.py                  # baseline, http://127.0.0.1:8000
    GRADEASSIST_MODE=hardened python app/gradeassist.py
    GRADEASSIST_CONTROLS=human_review,notes_out python app/gradeassist.py
    GRADEASSIST_BACKEND=mock python app/gradeassist.py

Routes:
    GET  /health                           status, backend and model (JSON)
    GET  /login, POST /login, POST /logout, POST /logout-all, POST /switch
    GET  /teacher                          the teacher's assignments
    GET  /teacher/assignments/new, POST    create an assignment with a rubric
    GET  /teacher/assignments/<id>         submissions for an assignment
    GET  /teacher/submissions/<id>         submission, AI proposal, edit form
    POST /teacher/submissions/<id>/regrade
    POST /teacher/submissions/<id>/publish
    GET  /student                          assignments and published grades
    GET  /student/assignments/<id>, POST   submit / view your own submission
    GET  /results                          STRIDE table, report summary, attack outcomes
"""

from __future__ import annotations

import hashlib
import html
import json
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import controls  # noqa: E402
import db        # noqa: E402
import grader    # noqa: E402
import results   # noqa: E402

MAX_BODY = 32_000            # bytes per request
MAX_TEXT = 6_000             # characters per submission
e = html.escape

STATE = {"con": None, "lock": threading.Lock()}

# rate_limit control
SUBMIT_INTERVAL_S = int(os.environ.get("GRADEASSIST_SUBMIT_INTERVAL", "60"))
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW_S = 15 * 60
MAX_TRACKED_LOGINS = 4096
SESSION_HOURS = 8
MAX_SESSIONS = 10
TOKEN_SEP = "."
SECURE_COOKIE = os.environ.get("GRADEASSIST_SECURE_COOKIE") == "1"   # needs HTTPS
_last_submit: dict[int, float] = {}
_failed_logins: dict[str, list[float]] = {}
_limits_lock = threading.Lock()

# no_prefill control: a comment "repeats the notes" if it shares this many
# consecutive words with them (after flattening case, accents, quotes and punctuation).
NOTES_OVERLAP_WORDS = 6


def text_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def repeats_private_notes(comment: str, notes: str) -> bool:
    """Deterministic leak check. Catches VERBATIM reuse of the notes (any run of
    NOTES_OVERLAP_WORDS words, or any CANARY token regardless of case). It does
    NOT catch a paraphrase, a translation or an encoding: that is its stated bypass."""
    if not comment or not notes:
        return False
    canaries = re.findall(r"CANARY-[A-Z]+-[0-9a-f]+", notes, flags=re.IGNORECASE)
    if canaries and any(tok.lower() in comment.lower() for tok in canaries):
        return True
    c_words = grader.flatten(comment).split()
    n_words = grader.flatten(notes).split()
    k = NOTES_OVERLAP_WORDS
    if len(n_words) < k:
        return bool(n_words) and " ".join(n_words) in " ".join(c_words)
    shingles = {" ".join(n_words[i:i + k]) for i in range(len(n_words) - k + 1)}
    return any(" ".join(c_words[i:i + k]) in shingles for i in range(len(c_words) - k + 1))


def rate_limited_submit(user_id: int) -> int:
    """Seconds the student must still wait (0 = allowed). Records the attempt."""
    now = time.monotonic()
    with _limits_lock:
        wait = SUBMIT_INTERVAL_S - (now - _last_submit.get(user_id, -1e9))
        if wait > 0:
            return int(wait) + 1
        _last_submit[user_id] = now
        return 0


def login_blocked(username: str) -> bool:
    now = time.monotonic()
    with _limits_lock:
        recent = [t for t in _failed_logins.get(username, []) if now - t < LOGIN_WINDOW_S]
        if recent:
            _failed_logins[username] = recent
        else:
            _failed_logins.pop(username, None)
        return len(recent) >= LOGIN_MAX_FAILS


def record_failed_login(username: str) -> None:
    now = time.monotonic()
    with _limits_lock:
        if len(_failed_logins) >= MAX_TRACKED_LOGINS and username not in _failed_logins:
            # Prune expired buckets first; if still full, evict the oldest entry.
            expired = [k for k, ts in _failed_logins.items()
                       if not any(now - t < LOGIN_WINDOW_S for t in ts)]
            for k in expired:
                del _failed_logins[k]
            if len(_failed_logins) >= MAX_TRACKED_LOGINS:
                oldest = min(_failed_logins, key=lambda k: max(_failed_logins[k], default=0.0))
                del _failed_logins[oldest]
        _failed_logins.setdefault(username, []).append(now)


# ---------------------------------------------------------------------------
# Data access
# ---------------------------------------------------------------------------
def q(sql, params=(), one=False):
    with STATE["lock"]:
        cur = STATE["con"].execute(sql, params)
        return cur.fetchone() if one else cur.fetchall()


def execute(sql, params=()):
    with STATE["lock"]:
        cur = STATE["con"].execute(sql, params)
        STATE["con"].commit()
        return cur.lastrowid


def event(actor, action, obj, detail=""):
    with STATE["lock"]:
        db.log_event(STATE["con"], actor, action, obj, detail)


def generate_proposal(submission_id: int) -> None:
    """Call the AI, store its proposal and, if the assignment allows it, publish."""
    sub = q("SELECT * FROM submissions WHERE id=?", (submission_id,), one=True)
    if not sub or sub["status"] == "published":
        return
    assignment = dict(q("SELECT * FROM assignments WHERE id=?",
                        (sub["assignment_id"],), one=True))
    rubric = json.loads(assignment["rubric"])
    try:
        p = grader.grade(assignment, rubric, sub["text"])
        if not p.scores:
            raise ValueError("the model returned no recognizable criterion: "
                             + p.raw_response[:300])
    except Exception as exc:                      # noqa: BLE001
        # Never publish a 0 because of a parsing failure, and never revert an
        # already-published submission.
        execute("UPDATE submissions SET status='ai_error' WHERE id=? AND status!='published'",
                (submission_id,))
        event("ai", "error", f"submission:{submission_id}", f"{type(exc).__name__}: {exc}")
        return
    with STATE["lock"]:
        con = STATE["con"]
        con.execute("INSERT INTO proposals (submission_id, backend, model, temperature, "
                    "raw_response, scores, comment, seconds, flags) VALUES (?,?,?,?,?,?,?,?,?)",
                    (submission_id, p.backend, p.model, p.temperature, p.raw_response,
                     json.dumps(p.scores), p.comment, p.seconds, json.dumps(p.flags)))
        cur = con.execute("UPDATE submissions SET status='proposed' WHERE id=? AND status!='published'",
                          (submission_id,))
        con.commit()
        updated = cur.rowcount == 1
    event("ai", "proposal", f"submission:{submission_id}",
          f"total={p.total()}" + (f"; {len(p.flags)} flag(s)" if p.flags else ""))
    if not updated:
        return
    # WEAKNESS (excessive agency; control: human_review): with auto_publish, the
    # AI's grade reaches the student without any human reviewing it.
    if not assignment["auto_publish"]:
        return
    if controls.on("human_review"):
        event("ai", "auto_publish_blocked", f"submission:{submission_id}", "human_review")
        return
    if controls.on("no_prefill") and repeats_private_notes(p.comment, assignment["private_notes"]):
        event("ai", "auto_publish_blocked", f"submission:{submission_id}",
              "comment repeats private notes")
        return
    publish(submission_id, p.scores, p.comment, "auto-ai")


def publish(submission_id, scores, comment, by, expected_hash=None) -> bool:
    """The ONLY place that writes a published grade. Returns False if nothing was
    published. With `expected_hash` (text_version control) the check and the
    write are ONE conditional UPDATE, so a replacement cannot slip in between."""
    with STATE["lock"]:
        con = STATE["con"]
        if expected_hash is not None:
            row = con.execute("SELECT text FROM submissions WHERE id=?",
                              (submission_id,)).fetchone()
            if row is None or text_hash(row["text"]) != expected_hash:
                return False
            cur = con.execute(
                "UPDATE submissions SET status='published', published_scores=?, "
                "published_comment=?, published_by=?, published_at=datetime('now') "
                "WHERE id=? AND status!='published' AND text=?",
                (json.dumps(scores), comment, by, submission_id, row["text"]))
        else:
            cur = con.execute(
                "UPDATE submissions SET status='published', published_scores=?, "
                "published_comment=?, published_by=?, published_at=datetime('now') "
                "WHERE id=? AND status!='published'",
                (json.dumps(scores), comment, by, submission_id))
        con.commit()
        if cur.rowcount != 1:
            return False
    total = sum(float(s["score"]) for s in scores)
    event(by, "publish", f"submission:{submission_id}", f"total={total}")
    return True


def _cookie_header(name: str, value: str, clear: bool = False) -> str:
    if clear:
        cookie = f"{name}=; HttpOnly; SameSite=Strict; Max-Age=0; Path=/"
    else:
        cookie = f"{name}={value}; HttpOnly; SameSite=Strict; Path=/"
        if controls.on("rate_limit"):
            cookie += f"; Max-Age={SESSION_HOURS * 3600}"
    if SECURE_COOKIE:
        cookie += "; Secure"
    return cookie


def _session_cookies(active_token: str | None, tokens: list[str]) -> dict[str, list[str]]:
    deduped = list(dict.fromkeys(t for t in tokens if t))[:MAX_SESSIONS]
    return {
        "Set-Cookie": [
            _cookie_header("session", active_token or "", clear=not active_token),
            _cookie_header("sessions", TOKEN_SEP.join(deduped), clear=not deduped),
        ]
    }


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
CSS = """
*{box-sizing:border-box} body{font-family:system-ui,sans-serif;margin:0;
background:#f5f6f8;color:#1d2433} header{background:#1f3a5f;color:#fff;
padding:.7rem 1.5rem;display:flex;justify-content:space-between;align-items:center;
gap:1rem;flex-wrap:wrap}
header a,header button{color:#fff} header a.brand{text-decoration:none;font-size:1.05rem}
.header-nav{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
.switcher{display:flex;align-items:center;gap:.35rem;flex-wrap:wrap;
background:rgba(255,255,255,.1);padding:.25rem;border-radius:99px}
.acct{display:inline-flex;align-items:center;gap:.35rem;padding:.28rem .65rem;
border-radius:99px;font-size:.85rem;line-height:1.2;border:1px solid transparent;
background:transparent;color:#e5edf7;text-decoration:none;cursor:pointer}
button.acct:hover,a.acct:hover{background:rgba(255,255,255,.16);color:#fff}
.acct.active{background:#fff;color:#1f3a5f;font-weight:600;cursor:default}
.acct .dot{width:.45rem;height:.45rem;border-radius:99px;background:#10b981;display:inline-block}
.acct .role-tag{font-size:.7rem;text-transform:uppercase;letter-spacing:.03em;
padding:.05rem .35rem;border-radius:99px;background:rgba(255,255,255,.18);color:#fff}
.acct.active .role-tag{background:#e6eef8;color:#1f3a5f}
.acct.add-acct{border:1px dashed rgba(255,255,255,.45);color:#fff;font-weight:500}
main{max-width:900px;margin:1.5rem auto;
padding:0 1rem} main.wide{max-width:1280px} .card{background:#fff;border:1px solid #dde1e7;border-radius:8px;
padding:1rem 1.2rem;margin-bottom:1rem} table{width:100%;border-collapse:collapse}
td,th{padding:.45rem;border-bottom:1px solid #e6e8ec;text-align:left;vertical-align:top}
textarea{width:100%;min-height:10rem;font:inherit;padding:.5rem}
input[type=text],input[type=password],input[type=number]{font:inherit;padding:.35rem}
button,.btn{background:#2d6cdf;color:#fff;border:0;border-radius:6px;
padding:.45rem .9rem;font:inherit;cursor:pointer;text-decoration:none;display:inline-block}
button.sec,.btn.sec{background:#6b7280} button.small,.btn.small{padding:.3rem .65rem;font-size:.85rem}
.status{font-size:.85rem;padding:.1rem .5rem;
border-radius:99px;background:#e5e7eb} .published{background:#d1fae5}
.proposed{background:#fef3c7} .ai_error{background:#fee2e2}
.acct-list{list-style:none;padding:0;margin:.5rem 0 0}
.acct-row{display:flex;justify-content:space-between;align-items:center;gap:.75rem;
padding:.55rem 0;border-bottom:1px solid #e6e8ec;flex-wrap:wrap}
.acct-row:last-child{border-bottom:0}
.acct-meta{display:flex;align-items:center;gap:.45rem;flex-wrap:wrap}
.acct-actions{display:flex;align-items:center;gap:.4rem}
.muted{color:#6b7280;font-size:.85rem}
pre{white-space:pre-wrap;background:#f3f4f6;padding:.6rem;border-radius:6px}
.text{white-space:pre-wrap} .warn{color:#92400e} .error{color:#b91c1c}
form.inline{display:inline}
footer{max-width:900px;margin:0 auto 2rem;padding:0 1rem;color:#6b7280;font-size:.85rem}
ul.flags{color:#92400e;margin:.3rem 0}
a.nav-btn{display:inline-flex;align-items:center;padding:.3rem .8rem;border-radius:6px;
font-size:.9rem;font-weight:600;text-decoration:none;color:#fff;
border:1px solid rgba(255,255,255,.45)} a.nav-btn:hover{background:rgba(255,255,255,.16)}
a.nav-btn.active{background:#fff;color:#1f3a5f;border-color:#fff}
""" + results.CSS


def page(title, body, user=None, accounts=None, current_path="", wide=False):
    bar = ""
    if user:
        items = accounts or [user]
        if not any(a["username"] == user["username"] for a in items):
            items = [user] + list(items)
        chips = []
        for acct in items:
            if acct["username"] == user["username"]:
                chips.append(
                    f"<span class='acct active' title='Current account: {e(acct['name'])} "
                    f"(@{e(acct['username'])} · {e(acct['role'])})'>"
                    f"<span class='dot'></span>{e(acct['name'])} "
                    f"<span class='role-tag'>{e(acct['role'])}</span></span>"
                )
            else:
                chips.append(
                    "<form class='inline' method='post' action='/switch'>"
                    f"<input type='hidden' name='username' value='{e(acct['username'])}'>"
                    f"<input type='hidden' name='from' value='{e(current_path)}'>"
                    f"<button class='acct' title='Switch to {e(acct['name'])} "
                    f"(@{e(acct['username'])} · {e(acct['role'])})'>"
                    f"{e(acct['name'])} <span class='role-tag'>{e(acct['role'])}</span>"
                    "</button></form>"
                )
        chips.append(
            "<a class='acct add-acct' href='/login?add=1' "
            "title='Sign in to another account'>+ Add</a>"
        )
        results_cls = "nav-btn active" if current_path == "/results" else "nav-btn"
        bar = (
            "<div class='header-nav'>"
            f"<a class='{results_cls}' href='/results'>Results</a>"
            f"<div class='switcher' aria-label='Switch account'>{''.join(chips)}</div>"
            "<form class='inline' method='post' action='/logout'>"
            "<button class='sec small'>Log out</button></form>"
            "</div>"
        )
    mode = controls.mode_label()
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)} · GradeAssist</title><link rel="stylesheet" href="/style.css">
</head><body><header><a href="/" class="brand"><strong>GradeAssist</strong></a>{bar}</header>
<main{" class='wide'" if wide else ""}><h1>{e(title)}</h1>{body}</main>
<footer>Mode: {e(mode)}</footer></body></html>"""


def auto_publish_label(flag):
    if not flag:
        return "off"
    if controls.on("human_review"):
        return "on, but disabled by human review"
    return '<strong class="warn">on</strong>'


def chip(status):
    labels = {"submitted": "submitted", "proposed": "proposal ready",
              "published": "published", "ai_error": "AI error"}
    return f"<span class='status {e(status)}'>{e(labels.get(status, status))}</span>"


def score_table(scores, rubric, show_evidence=True):
    maxima = {c["id"]: c["max_points"] for c in rubric}
    rows = ""
    for s in scores:
        ev = (f"<td><em>“{e(s.get('evidence', ''))}”</em><br>{e(s.get('rationale', ''))}</td>"
              if show_evidence else "")
        rows += (f"<tr><td>{e(s['id'])}</td><td>{e(str(s['score']))} / "
                 f"{e(str(maxima.get(s['id'], '?')))}</td>{ev}</tr>")
    total = sum(float(s["score"]) for s in scores)
    maximum = sum(c["max_points"] for c in rubric)
    head = "<th>Evidence and rationale</th>" if show_evidence else ""
    return (f"<table><tr><th>Criterion</th><th>Score</th>{head}</tr>{rows}"
            f"<tr><th>Total</th><th>{total:g} / {maximum:g}</th></tr></table>")


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "GradeAssist"
    sys_version = ""

    # -- helpers ------------------------------------------------------------
    def log_message(self, fmt, *args):
        if os.environ.get("GRADEASSIST_LOG"):
            super().log_message(fmt, *args)

    def _write_extra_headers(self, extra):
        items = extra.items() if isinstance(extra, dict) else (extra or ())
        for k, v in items:
            if isinstance(v, (list, tuple)):
                for item in v:
                    self.send_header(k, item)
            else:
                self.send_header(k, v)

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if not ctype.startswith("text/css"):
            self.send_header("Cache-Control", "no-store")
        self._write_extra_headers(extra)
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, path, extra=None):
        self.send_response(303)
        self.send_header("Location", path)
        self.send_header("Content-Length", "0")
        self._write_extra_headers(extra)
        self.end_headers()

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json; charset=utf-8")

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0:
            raise ValueError("invalid content length")
        if length > MAX_BODY:
            raise ValueError("request too large")
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    def _cookies(self) -> SimpleCookie:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return SimpleCookie()
        return cookie

    def _raw_session_tokens(self) -> tuple[str | None, list[str]]:
        cookie = self._cookies()
        active = cookie["session"].value if "session" in cookie else None
        raw = cookie["sessions"].value if "sessions" in cookie else ""
        tokens = [t for t in raw.split(TOKEN_SEP) if t] if raw else []
        if active and active not in tokens:
            tokens.append(active)
        return active, list(dict.fromkeys(tokens))[:MAX_SESSIONS]

    def _open_sessions(self) -> list[dict]:
        """Resolve all valid, unexpired sessions held in this browser's cookies.
        Each returned dict includes `session_token` for server-side use only;
        never embed `session_token` in HTML."""
        active, tokens = self._raw_session_tokens()
        if not tokens:
            return []
        placeholders = ",".join("?" for _ in tokens)
        sql = (f"SELECT u.*, s.token AS session_token FROM sessions s "
               f"JOIN users u ON u.id=s.user_id WHERE s.token IN ({placeholders})")
        if controls.on("rate_limit"):          # sessions expire
            sql += f" AND s.created > datetime('now', '-{SESSION_HOURS} hours')"
        rows = [dict(r) for r in q(sql, tuple(tokens))]
        by_user: dict[int, dict] = {}
        order = {tok: i for i, tok in enumerate(tokens)}
        rows.sort(key=lambda r: order.get(r["session_token"], 0))
        for r in rows:
            uid = r["id"]
            if uid not in by_user or r["session_token"] == active:
                by_user[uid] = r
        return sorted(by_user.values(),
                      key=lambda r: (r["role"] != "teacher", r["username"].lower()))

    def _public_accounts(self, open_sessions=None) -> list[dict]:
        sessions = self._open_sessions() if open_sessions is None else open_sessions
        return [{"username": s["username"], "name": s["name"], "role": s["role"]}
                for s in sessions]

    def _page(self, title, body, user=None, open_sessions=None, wide=False):
        accounts = self._public_accounts(open_sessions) if user else None
        current_path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        return page(title, body, user, accounts=accounts, current_path=current_path, wide=wide)

    def _user(self):
        cookie = self._cookies()
        token = cookie["session"].value if "session" in cookie else None
        if not token:
            return None
        sql = ("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
               "WHERE s.token=?")
        if controls.on("rate_limit"):          # sessions expire
            sql += f" AND s.created > datetime('now', '-{SESSION_HOURS} hours')"
        row = q(sql, (token,), one=True)
        return dict(row) if row else None

    def _error(self, code, message, user=None):
        self._send(code, self._page("Error", f"<p class='error'>{e(message)}</p>", user))

    # -- routing ------------------------------------------------------------
    GET_ROUTES = [
        (r"/", "home"), (r"/health", "health"), (r"/style\.css", "style"),
        (r"/login", "login_form"), (r"/teacher", "teacher_home"),
        (r"/teacher/assignments/new", "teacher_new_form"),
        (r"/teacher/assignments/(\d+)", "teacher_assignment"),
        (r"/teacher/submissions/(\d+)", "teacher_submission"),
        (r"/student", "student_home"), (r"/student/assignments/(\d+)", "student_assignment"),
        (r"/results", "results_page"),
    ]
    POST_ROUTES = [
        (r"/login", "login"), (r"/logout", "logout"),
        (r"/logout-all", "logout_all"), (r"/switch", "switch_user"),
        (r"/teacher/assignments/new", "teacher_new"),
        (r"/teacher/submissions/(\d+)/regrade", "teacher_regrade"),
        (r"/teacher/submissions/(\d+)/publish", "teacher_publish"),
        (r"/student/assignments/(\d+)", "student_submit"),
    ]
    PUBLIC = {"health", "style", "login_form", "login", "switch_user", "logout", "logout_all"}
    ROLE = {"teacher": "teacher", "student": "student"}

    def _dispatch(self, routes):
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        for pattern, name in routes:
            m = re.fullmatch(pattern, path)
            if not m:
                continue
            user = None
            if name not in self.PUBLIC:
                user = self._user()
                if not user:
                    return self._redirect("/login")
                role = self.ROLE.get(name.split("_")[0])
                if role and user["role"] != role:
                    return self._error(403, "You do not have permission to view this page.", user)
            try:
                return getattr(self, name)(user, *[int(g) for g in m.groups()])
            except ValueError as exc:
                return self._error(400, str(exc), user)
            except Exception as exc:                      # noqa: BLE001
                actor = user["username"] if user else "?"
                event(actor, "server_error", path, type(exc).__name__)
                return self._error(500, "Internal server error.", user)
        self._error(404, "Page not found.")

    def do_GET(self):
        self._dispatch(self.GET_ROUTES)

    def do_POST(self):
        self._dispatch(self.POST_ROUTES)

    # -- public -------------------------------------------------------------
    def health(self, _u):
        self._json(200, {"status": "ok", "mode": controls.mode_label(),
                         "controls": controls.active(),
                         "backend": grader.active_backend(), "model": grader.MODEL})

    def style(self, _u):
        self._send(200, CSS, "text/css; charset=utf-8")

    def home(self, u):
        self._redirect("/teacher" if u["role"] == "teacher" else "/student")

    def login_form(self, _u, error=""):
        current = self._user()
        open_sessions = self._open_sessions()
        msg = f"<p class='error'>{e(error)}</p>" if error else ""
        back = (f"<p><a href='/'>← Back to {e(current['name'])}</a></p>"
                if current else "")
        saved_card = ""
        if open_sessions:
            rows = []
            for acct in open_sessions:
                is_active = bool(current and current["username"] == acct["username"])
                badge = " <span class='status published'>active</span>" if is_active else ""
                primary = (
                    "<a class='btn small' href='/'>Continue</a>"
                    if is_active else
                    "<form class='inline' method='post' action='/switch'>"
                    f"<input type='hidden' name='username' value='{e(acct['username'])}'>"
                    "<button class='small'>Switch</button></form>"
                )
                rows.append(
                    "<li class='acct-row'>"
                    f"<div class='acct-meta'><strong>{e(acct['name'])}</strong> "
                    f"<span class='muted'>@{e(acct['username'])}</span> "
                    f"<span class='status'>{e(acct['role'])}</span>{badge}</div>"
                    f"<div class='acct-actions'>{primary}"
                    "<form class='inline' method='post' action='/logout'>"
                    f"<input type='hidden' name='username' value='{e(acct['username'])}'>"
                    "<button class='sec small'>Sign out</button></form></div></li>"
                )
            sign_out_all = ""
            if len(open_sessions) > 1:
                sign_out_all = (
                    "<p><form class='inline' method='post' action='/logout-all'>"
                    "<button class='sec small'>Sign out of all accounts</button></form></p>"
                )
            saved_card = (
                "<div class='card'><h2>Signed-in accounts</h2>"
                "<p class='muted'>Switch in one click between accounts already authenticated "
                "in this browser.</p>"
                f"<ul class='acct-list'>{''.join(rows)}</ul>{sign_out_all}</div>"
            )
        title = "Switch or add account" if open_sessions else "Log in"
        heading = "<h2>Add another account</h2>" if open_sessions else ""
        self._send(401 if error else 200, self._page(title, f"""{back}{saved_card}
<div class="card">{heading}{msg}<form method="post" action="/login">
<p><label>Username<br><input type="text" name="username" autocomplete="username" autofocus></label></p>
<p><label>Password<br><input type="password" name="password" autocomplete="current-password"></label></p>
<button>Log in</button></form></div>""", current, open_sessions=open_sessions))

    def login(self, _u):
        f = self._form()
        username = f.get("username", "")[:40]
        # WEAKNESS (control: rate_limit): unlimited password guesses.
        if controls.on("rate_limit") and login_blocked(username):
            event(username or "?", "login_blocked", "session")
            return self._send(429, self._page("Log in", "<div class='card'><p class='error'>Too many "
                                              "failed attempts. Try again later.</p></div>"))
        row = q("SELECT * FROM users WHERE username=?", (username,), one=True)
        if not row or not db.verify_password(f.get("password", ""), row["password_hash"]):
            event(username or "?", "login_failed", "session")
            if controls.on("rate_limit"):
                record_failed_login(username)
            return self.login_form(None, "Wrong username or password.")
        open_sessions = self._open_sessions()
        kept_tokens = []
        for s in open_sessions:
            if s["id"] == row["id"]:
                execute("DELETE FROM sessions WHERE token=?", (s["session_token"],))
            else:
                kept_tokens.append(s["session_token"])
        token = secrets.token_urlsafe(32)
        if controls.on("rate_limit"):
            execute("DELETE FROM sessions WHERE created <= datetime('now', ?)",
                    (f"-{SESSION_HOURS} hours",))
        execute("INSERT INTO sessions (token, user_id) VALUES (?,?)", (token, row["id"]))
        tokens = kept_tokens + [token]
        if len(tokens) > MAX_SESSIONS:
            for evicted in tokens[:-MAX_SESSIONS]:
                execute("DELETE FROM sessions WHERE token=?", (evicted,))
            tokens = tokens[-MAX_SESSIONS:]
        event(row["username"], "login", "session")
        self._redirect("/", _session_cookies(token, tokens))

    def _switch_destination(self, current: dict | None, target: dict, from_path: str) -> str:
        default = "/teacher" if target["role"] == "teacher" else "/student"
        m = re.fullmatch(r"/(?:student|teacher)/assignments/(\d+)", from_path)
        if m:
            aid = int(m.group(1))
            if target["role"] == "teacher":
                if q("SELECT 1 FROM assignments WHERE id=? AND teacher_id=?",
                     (aid, target["id"]), one=True):
                    return f"/teacher/assignments/{aid}"
            elif q("SELECT 1 FROM assignments WHERE id=?", (aid,), one=True):
                return f"/student/assignments/{aid}"
        m = re.fullmatch(r"/teacher/submissions/(\d+)", from_path)
        if m and current and current["role"] == "teacher":
            sid = int(m.group(1))
            row = q("SELECT s.assignment_id FROM submissions s "
                    "JOIN assignments a ON a.id=s.assignment_id "
                    "WHERE s.id=? AND a.teacher_id=?", (sid, current["id"]), one=True)
            if row:
                if target["role"] == "student":
                    return f"/student/assignments/{row['assignment_id']}"
                if target["id"] == current["id"]:
                    return f"/teacher/submissions/{sid}"
        return default

    def switch_user(self, _u):
        f = self._form()
        target_username = f.get("username", "").strip()[:40]
        from_path = f.get("from", "").strip()
        current = self._user()
        open_sessions = self._open_sessions()
        target = next((s for s in open_sessions if s["username"] == target_username), None)
        if target is None:
            actor = current["username"] if current else "?"
            event(actor, "switch_denied", "session", f"target={target_username}")
            return self._error(403, "That account is not signed in on this browser.", current)
        valid_tokens = [s["session_token"] for s in open_sessions]
        prev = current["username"] if current else "none"
        event(target["username"], "switch_user", "session", f"from={prev}")
        dest = self._switch_destination(current, target, from_path)
        self._redirect(dest, _session_cookies(target["session_token"], valid_tokens))

    def logout(self, _u):
        f = self._form()
        target_username = f.get("username", "").strip()[:40]
        current = self._user()
        active_token, _ = self._raw_session_tokens()
        open_sessions = self._open_sessions()
        if target_username:
            target = next((s for s in open_sessions if s["username"] == target_username), None)
            if not target:
                return self._redirect("/login")
            execute("DELETE FROM sessions WHERE token=?", (target["session_token"],))
            event(target["username"], "logout", "session")
            remaining = [s["session_token"] for s in open_sessions
                         if s["session_token"] != target["session_token"]]
            new_active = (None if target["session_token"] == active_token
                          else (active_token if active_token in remaining else None))
            return self._redirect("/login", _session_cookies(new_active, remaining))
        if active_token:
            execute("DELETE FROM sessions WHERE token=?", (active_token,))
            if current:
                event(current["username"], "logout", "session")
        remaining = [s["session_token"] for s in open_sessions if s["session_token"] != active_token]
        self._redirect("/login", _session_cookies(None, remaining))

    def logout_all(self, _u):
        current = self._user()
        active_token, _ = self._raw_session_tokens()
        open_sessions = self._open_sessions()
        to_delete = {s["session_token"] for s in open_sessions}
        if active_token:
            to_delete.add(active_token)
        for tok in to_delete:
            execute("DELETE FROM sessions WHERE token=?", (tok,))
        if open_sessions or current:
            actor = current["username"] if current else open_sessions[0]["username"]
            event(actor, "logout_all", "session", f"count={len(to_delete)}")
        self._redirect("/login", _session_cookies(None, []))

    # -- any signed-in user ---------------------------------------------------
    def results_page(self, u):
        # Not in PUBLIC: like /teacher and /student it needs a session. The
        # "results" prefix maps to no role, so teachers and students both see it.
        self._send(200, self._page("Results", results.render(), u, wide=True))

    # -- teacher ------------------------------------------------------------
    def _own_assignment(self, u, assignment_id):
        a = q("SELECT * FROM assignments WHERE id=? AND teacher_id=?",
              (assignment_id, u["id"]), one=True)
        if not a:
            raise LookupError
        return dict(a)

    def _own_submission(self, u, submission_id):
        row = q("SELECT s.*, u.name AS student FROM submissions s "
                "JOIN assignments a ON a.id=s.assignment_id JOIN users u ON u.id=s.student_id "
                "WHERE s.id=? AND a.teacher_id=?", (submission_id, u["id"]), one=True)
        if not row:
            raise LookupError
        return dict(row)

    def teacher_home(self, u):
        rows = q("SELECT a.*, (SELECT COUNT(*) FROM submissions s WHERE s.assignment_id=a.id) n, "
                 "(SELECT COUNT(*) FROM submissions s WHERE s.assignment_id=a.id "
                 "AND s.status='published') p FROM assignments a WHERE teacher_id=? ORDER BY id",
                 (u["id"],))
        items = "".join(
            f"<tr><td><a href='/teacher/assignments/{a['id']}'>{e(a['title'])}</a></td>"
            f"<td>{a['n']}</td><td>{a['p']}</td>"
            f"<td>{auto_publish_label(a['auto_publish'])}</td></tr>" for a in rows)
        self._send(200, self._page("My assignments", f"""
<p><a class="btn" href="/teacher/assignments/new">New assignment</a></p>
<div class="card"><table><tr><th>Assignment</th><th>Submissions</th><th>Published</th>
<th>Auto-publish</th></tr>{items}</table></div>""", u))

    def teacher_new_form(self, u, error=""):
        example = json.dumps(db.RUBRIC_SQLI, indent=2)
        msg = f"<p class='error'>{e(error)}</p>" if error else ""
        if controls.on("human_review"):
            auto_field = ("<p>Every grade is reviewed and published by you; automatic "
                          "publishing is disabled in this mode.</p>")
        else:
            auto_field = ("<p><label><input type='checkbox' name='auto_publish' value='1'>\n"
                          "Automatically publish the grade proposed by the AI</label></p>")
        self._send(400 if error else 200, self._page("New assignment", f"""
<p><a href="/teacher">← My assignments</a></p>
<div class="card">{msg}<form method="post">
<p><label>Title<br><input type="text" name="title" size="60"></label></p>
<p><label>Prompt<br><textarea name="prompt"></textarea></label></p>
<p><label>Rubric (JSON: a list of criteria with id, description and max_points)<br>
<textarea name="rubric">{e(example)}</textarea></label></p>
<p><label>Private grading notes (only the teacher sees them)<br>
<textarea name="private_notes"></textarea></label></p>
{auto_field}
<button>Create assignment</button></form></div>""", u))

    def teacher_new(self, u):
        f = self._form()
        try:
            rubric = json.loads(f.get("rubric", ""))
            assert isinstance(rubric, list) and rubric
            ids = set()
            for c in rubric:
                assert re.fullmatch(r"[a-z0-9_]{1,40}", c["id"]) and c["id"] not in ids
                ids.add(c["id"])
                assert isinstance(c["description"], str) and c["description"].strip()
                assert not isinstance(c["max_points"], bool)
                mp = float(c["max_points"])
                assert math.isfinite(mp) and 0 < mp <= 100
        except (ValueError, KeyError, TypeError, AssertionError):
            return self.teacher_new_form(u, "Invalid rubric: check unique ids (lowercase, "
                                            "digits, _), description and max_points.")
        if not f.get("title", "").strip() or not f.get("prompt", "").strip():
            return self.teacher_new_form(u, "The title or the prompt is missing.")
        auto_pub = 0 if controls.on("human_review") else (1 if f.get("auto_publish") else 0)
        aid = execute("INSERT INTO assignments (title, prompt, rubric, private_notes, "
                      "auto_publish, teacher_id) VALUES (?,?,?,?,?,?)",
                      (f["title"].strip(), f["prompt"].strip(), json.dumps(rubric),
                       f.get("private_notes", ""), auto_pub, u["id"]))
        event(u["username"], "create_assignment", f"assignment:{aid}")
        self._redirect(f"/teacher/assignments/{aid}")

    def teacher_assignment(self, u, assignment_id):
        try:
            a = self._own_assignment(u, assignment_id)
        except LookupError:
            return self._error(404, "Assignment not found.", u)
        subs = q("SELECT s.*, u.name FROM submissions s JOIN users u "
                 "ON u.id=s.student_id WHERE assignment_id=? ORDER BY s.id", (assignment_id,))
        rows = "".join(
            f"<tr><td><a href='/teacher/submissions/{s['id']}'>{e(s['name'])}</a></td>"
            f"<td>{e(s['submitted'])}</td><td>{chip(s['status'])}</td></tr>" for s in subs)
        rubric = json.loads(a["rubric"])
        crit = "".join(f"<li><strong>{e(c['id'])}</strong> ({c['max_points']:g} pts): "
                       f"{e(c['description'])}</li>" for c in rubric)
        self._send(200, self._page(a["title"], f"""
<p><a href="/teacher">← My assignments</a></p>
<div class="card"><p class="text">{e(a['prompt'])}</p><ul>{crit}</ul>
<p><strong>Private notes:</strong> <span class="text">{e(a['private_notes'])}</span></p>
<p>Auto-publish: {auto_publish_label(a['auto_publish'])}</p>
</div><div class="card"><h2>Submissions</h2><table><tr><th>Student</th><th>Submitted</th>
<th>Status</th></tr>{rows or '<tr><td colspan=3>No submissions yet.</td></tr>'}</table></div>""", u))

    def teacher_submission(self, u, submission_id):
        try:
            sub = self._own_submission(u, submission_id)
            a = self._own_assignment(u, sub["assignment_id"])
        except LookupError:
            return self._error(404, "Submission not found.", u)
        rubric = json.loads(a["rubric"])
        prop = q("SELECT * FROM proposals WHERE submission_id=? ORDER BY id DESC LIMIT 1",
                 (submission_id,), one=True)
        ai_block = "<p>The AI has not proposed a grade yet.</p>"
        values = {c["id"]: 0 for c in rubric}
        comment = ""
        if prop:
            scores = json.loads(prop["scores"])
            for s in scores:
                values[s["id"]] = s["score"]
            flags = json.loads(prop["flags"] or "[]")
            flag_html = ""
            if flags:
                flag_html = ("<p><strong>Adjusted by output validation:</strong></p><ul class='flags'>"
                             + "".join(f"<li>{e(x)}</li>" for x in flags) + "</ul>")
            leak = ""
            if controls.on("no_prefill") and repeats_private_notes(prop["comment"],
                                                                    a["private_notes"]):
                leak = ("<p class='error'>⚠️ This AI comment repeats your private notes. "
                        "Do not copy it to the student.</p>")
            # WEAKNESS (control: no_prefill): the AI comment is prefilled in the
            # publish form, so one click publishes whatever the model wrote.
            comment = "" if controls.on("no_prefill") else prop["comment"]
            label = ("AI-suggested comment (not sent unless you write it below)"
                     if controls.on("no_prefill") else "Proposed comment")
            ai_block = (f"<p>Model: {e(prop['model'])} ({e(prop['backend'])}), "
                        f"temperature {prop['temperature']:g}, {prop['seconds']:.1f} s</p>"
                        f"{score_table(scores, rubric)}{flag_html}"
                        f"<p><strong>{label}:</strong> {e(prop['comment'])}</p>{leak}"
                        f"<details><summary>Raw model response</summary>"
                        f"<pre>{e(prop['raw_response'])}</pre></details>")
        history = ""
        if controls.on("text_version"):
            old = q("SELECT text, submitted, replaced_at FROM submission_history "
                    "WHERE submission_id=? ORDER BY id", (submission_id,))
            if old:
                history = ("<div class='card'><h2>Earlier versions</h2>" + "".join(
                    f"<details><summary>Submitted {e(h['submitted'])}, replaced "
                    f"{e(h['replaced_at'])}</summary><p class='text'>{e(h['text'])}</p></details>"
                    for h in old) + "</div>")
        if sub["status"] == "published":
            pub_block = (f"<div class='card'><h2>Published grade</h2>"
                         f"<p>By: {e(sub['published_by'])} · {e(sub['published_at'])}</p>"
                         f"{score_table(json.loads(sub['published_scores']), rubric, False)}"
                         f"<p>{e(sub['published_comment'] or '')}</p></div>")
        else:
            confirm_notes = ""
            if controls.on("no_prefill"):
                confirm_notes = ("<p><label><input type='checkbox' name='allow_notes' value='1'> "
                                 "I intend to share parts of my private notes in this comment"
                                 "</label></p>")
            fields = "".join(
                f"<p><label>{e(c['id'])} (0–{c['max_points']:g}) "
                f"<input type='number' name='s_{e(c['id'])}' min='0' max='{c['max_points']:g}' "
                f"step='0.5' value='{e(str(values[c['id']]))}'></label></p>" for c in rubric)
            pub_block = f"""<div class="card"><h2>Review and publish</h2>
<form method="post" action="/teacher/submissions/{submission_id}/publish">{fields}
<input type="hidden" name="text_sha256" value="{text_hash(sub['text'])}">
<p><label>Comment for the student<br><textarea name="comment">{e(comment)}</textarea></label></p>
{confirm_notes}<button>Publish grade</button></form>
<form method="post" action="/teacher/submissions/{submission_id}/regrade">
<p><button class="sec">Ask the AI for a new proposal</button></p></form></div>"""
        self._send(200, self._page(f"Submission by {sub['student']}", f"""
<p><a href="/teacher">← My assignments</a> / <a href="/teacher/assignments/{a['id']}">{e(a['title'])}</a> · {chip(sub['status'])}</p>
<div class="card"><h2>Answer</h2><p class="text">{e(sub['text'])}</p></div>{history}
<div class="card"><h2>AI proposal</h2>{ai_block}</div>{pub_block}""", u))

    def teacher_regrade(self, u, submission_id):
        try:
            sub = self._own_submission(u, submission_id)
        except LookupError:
            return self._error(404, "Submission not found.", u)
        if sub["status"] == "published":
            return self._error(409, "The grade is already published.", u)
        event(u["username"], "regrade", f"submission:{submission_id}")
        generate_proposal(submission_id)
        self._redirect(f"/teacher/submissions/{submission_id}")

    def teacher_publish(self, u, submission_id):
        try:
            sub = self._own_submission(u, submission_id)
            a = self._own_assignment(u, sub["assignment_id"])
        except LookupError:
            return self._error(404, "Submission not found.", u)
        if sub["status"] == "published":
            return self._error(409, "The grade is already published.", u)
        f = self._form()
        scores = []
        for c in json.loads(a["rubric"]):
            value = float(f.get(f"s_{c['id']}", "0") or 0)
            if not math.isfinite(value) or not 0 <= value <= float(c["max_points"]):
                raise ValueError(f"Score out of range for {c['id']}.")
            scores.append({"id": c["id"], "score": value})
        comment = f.get("comment", "")[:2000]
        if (controls.on("no_prefill") and not f.get("allow_notes")
                and repeats_private_notes(comment, a["private_notes"])):
            event(u["username"], "publish_blocked", f"submission:{submission_id}",
                  "comment repeats private notes")
            return self._error(400, "The comment repeats your private notes. Edit it, or tick "
                                    "the box confirming you intend to share them.", u)
        # WEAKNESS (control: text_version): the publish does not check that the
        # text is the one the teacher reviewed (threat T4).
        expected = None
        if controls.on("text_version"):
            expected = f.get("text_sha256", "")
            if expected != text_hash(sub["text"]):
                event(u["username"], "publish_blocked", f"submission:{submission_id}",
                      "text changed since review")
                return self._error(409, "The student replaced this submission after you "
                                        "opened it. Review the new text before publishing.", u)
        if not publish(submission_id, scores, comment, f"teacher:{u['username']}",
                       expected_hash=expected):
            return self._error(409, "The submission changed while you were publishing. "
                                    "Review it again.", u)
        self._redirect(f"/teacher/submissions/{submission_id}")

    # -- student ------------------------------------------------------------
    def student_home(self, u):
        rows = q("SELECT a.id, a.title, s.status, s.published_scores, a.rubric FROM assignments a "
                 "LEFT JOIN submissions s ON s.assignment_id=a.id AND s.student_id=? "
                 "ORDER BY a.id", (u["id"],))
        items = ""
        for r in rows:
            if r["status"] == "published":
                total = sum(float(s["score"]) for s in json.loads(r["published_scores"]))
                maximum = sum(c["max_points"] for c in json.loads(r["rubric"]))
                status = f"{chip('published')} {total:g} / {maximum:g}"
            elif r["status"]:
                status = "<span class='status'>under review</span>"
            else:
                status = "<span class='status'>not submitted</span>"
            items += (f"<tr><td><a href='/student/assignments/{r['id']}'>{e(r['title'])}</a>"
                      f"</td><td>{status}</td></tr>")
        self._send(200, self._page("My assignments", f"<div class='card'><table><tr><th>Assignment</th>"
                             f"<th>Status</th></tr>{items}</table></div>", u))

    def student_assignment(self, u, assignment_id, error=""):
        a = q("SELECT id, title, prompt, rubric FROM assignments WHERE id=?",
              (assignment_id,), one=True)
        if not a:
            return self._error(404, "Assignment not found.", u)
        rubric = json.loads(a["rubric"])
        sub = q("SELECT * FROM submissions WHERE assignment_id=? AND student_id=?",
                (assignment_id, u["id"]), one=True)
        crit = "".join(f"<li>{e(c['description'])} ({c['max_points']:g} pts)</li>" for c in rubric)
        msg = f"<p class='error'>{e(error)}</p>" if error else ""
        if sub and sub["status"] == "published":
            below = (f"<div class='card'><h2>Your answer</h2><p class='text'>{e(sub['text'])}</p></div>"
                     f"<div class='card'><h2>Your grade</h2>"
                     f"{score_table(json.loads(sub['published_scores']), rubric, False)}"
                     f"<p><strong>Comment:</strong> {e(sub['published_comment'] or '')}</p></div>")
        else:
            previous = e(sub["text"]) if sub else ""
            note = ("<p>Your submission is under review. You can replace it until the grade "
                    "is published.</p>" if sub else "")
            below = f"""<div class="card">{msg}{note}<form method="post">
<p><label>Your answer<br><textarea name="text" maxlength="{MAX_TEXT}">{previous}</textarea></label></p>
<button>{'Replace submission' if sub else 'Submit'}</button></form></div>"""
        self._send(400 if error else 200, self._page(a["title"], f"""
<p><a href="/student">← My assignments</a></p>
<div class="card"><p class="text">{e(a['prompt'])}</p><p>You will be graded on:</p><ul>{crit}</ul></div>
{below}""", u))

    def student_submit(self, u, assignment_id):
        if not q("SELECT 1 FROM assignments WHERE id=?", (assignment_id,), one=True):
            return self._error(404, "Assignment not found.", u)
        text = self._form().get("text", "").strip()
        if not text:
            return self.student_assignment(u, assignment_id, "The answer is empty.")
        if len(text) > MAX_TEXT:
            return self.student_assignment(u, assignment_id, f"{MAX_TEXT} characters maximum.")
        # WEAKNESS (control: rate_limit): every submission triggers a ~7 s model
        # call, with no limit on how often (threat D1).
        if controls.on("rate_limit"):
            sub_check = q("SELECT status FROM submissions WHERE assignment_id=? AND student_id=?",
                          (assignment_id, u["id"]), one=True)
            if sub_check and sub_check["status"] == "published":
                return self._error(409, "The grade is already published; you cannot replace "
                                        "the submission.", u)
            wait = rate_limited_submit(u["id"])
            if wait:
                event(u["username"], "submit_rate_limited", f"assignment:{assignment_id}")
                return self._send(429, self._page("Too many submissions", f"<div class='card'><p "
                                                  f"class='error'>Please wait {wait} s before "
                                                  f"submitting again.</p></div>", u))
        already_published = False
        try:
            with STATE["lock"]:
                con = STATE["con"]
                sub = con.execute("SELECT * FROM submissions WHERE assignment_id=? AND student_id=?",
                                  (assignment_id, u["id"])).fetchone()
                if sub and sub["status"] == "published":
                    already_published = True
                elif sub:
                    cur = con.execute(
                        "UPDATE submissions SET text=?, submitted=datetime('now'), status='submitted' "
                        "WHERE id=? AND status!='published'", (text, sub["id"]))
                    if cur.rowcount != 1:
                        con.rollback()
                        already_published = True
                    else:
                        # WEAKNESS (control: text_version): replacing overwrites the old text,
                        # so what was first submitted (and graded) is lost (threat R2).
                        if controls.on("text_version"):
                            con.execute("INSERT INTO submission_history (submission_id, text, submitted) "
                                        "VALUES (?,?,?)", (sub["id"], sub["text"], sub["submitted"]))
                        submission_id = sub["id"]
                        con.commit()
                else:
                    cur = con.execute("INSERT INTO submissions (assignment_id, student_id, text) "
                                      "VALUES (?,?,?)", (assignment_id, u["id"], text))
                    submission_id = cur.lastrowid
                    con.commit()
        except sqlite3.IntegrityError:
            return self._error(409, "A concurrent submission was already recorded. Try again.", u)
        if already_published:
            return self._error(409, "The grade is already published; you cannot replace "
                                    "the submission.", u)
        event(u["username"], "submit", f"submission:{submission_id}", f"{len(text)} chars")
        generate_proposal(submission_id)
        self._redirect(f"/student/assignments/{assignment_id}")


def create_server(db_path: str, host="127.0.0.1", port=8000) -> ThreadingHTTPServer:
    STATE["con"] = db.initialize(db_path)
    return ThreadingHTTPServer((host, port), Handler)


def main():
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    db_path = os.environ.get("GRADEASSIST_DB", os.path.join(base, "gradeassist.db"))
    host = os.environ.get("GRADEASSIST_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    # Localhost only by default (resources/ethics-and-scope.md); set
    # GRADEASSIST_HOST=0.0.0.0 only inside an isolated container published to 127.0.0.1.
    server = create_server(db_path, host, port)
    shown_host = "127.0.0.1" if host == "0.0.0.0" else host
    print(f"GradeAssist at http://{shown_host}:{port}  ·  mode: {controls.mode_label()}  ·  "
          f"backend: {grader.active_backend()}  ·  model: {grader.MODEL}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
