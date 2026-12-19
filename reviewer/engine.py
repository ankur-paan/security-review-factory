"""Durable, single-writer scheduler. Each provider reply is its own checkpoint."""

import json
import sqlite3
import time
from contextlib import contextmanager

from .protocol import Invalid, envelope, verify
from .providers import StopProvider, Temporary


@contextmanager
def writer(folder):
    lock = sqlite3.connect(folder / "writer.lock", timeout=0)
    try:
        try:
            lock.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError:
            raise ValueError("Another writer owns this run.") from None
        yield
    finally:
        lock.close()


def event(db, unit, role, provider, status, detail):
    db.execute("INSERT INTO events(unit,role,provider,status,detail) VALUES(?,?,?,?,?)",
               (unit, role, provider, status, json.dumps(detail)))


def votes_for(db, unit):
    return {role: json.loads(body) for role, body in db.execute(
        "SELECT role,detail FROM events WHERE unit=? AND status='verified'", (unit,)
    )}


def next_role(votes):
    for role in ("reviewer_a", "reviewer_b"):
        if role not in votes:
            return role
    if "arbiter" not in votes and any(v["verdict"] != "accepted" for v in votes.values()):
        return "arbiter"
    return None


def finish(db, unit, state, reason=None):
    with db:
        db.execute("UPDATE units SET state=?,reason=? WHERE id=?", (state, reason, unit))
        role = "doctor" if state == "blocked" else "integrator"
        event(db, unit, role, "factory", state, reason)


def run(db, provider, dispatch, budget=None, attempts=3, retry=False):
    revision = db.execute("SELECT revision FROM scope").fetchone()[0]
    if retry:
        with db:
            db.execute("UPDATE units SET state='pending', reason=NULL WHERE state='blocked'")
    used = 0
    queue = db.execute("SELECT id FROM units WHERE state='pending' ORDER BY id").fetchall()
    for (uid,) in queue:
        unit = db.execute("SELECT * FROM units WHERE id=?", (uid,)).fetchone()
        votes = votes_for(db, uid)
        while role := next_role(votes):
            ticket = envelope(revision, unit, role, votes)
            for attempt in range(attempts):
                if budget is not None and used >= budget:
                    return
                used += 1
                print(f"call {used} / unit {uid} / {role} / attempt {attempt + 1}", flush=True)
                with db:
                    event(db, uid, role, provider, "dispatched", attempt + 1)
                try:
                    vote = verify(ticket, dispatch(ticket))
                except StopProvider as exc:
                    with db:
                        event(db, uid, role, provider, "paused", str(exc))
                    raise
                except (Invalid, Temporary) as exc:
                    with db:
                        event(db, uid, role, provider, "rejected", str(exc))
                    if isinstance(exc, Invalid):
                        ticket["gate_feedback"] = str(exc)
                    if attempt + 1 == attempts:
                        if isinstance(exc, Temporary):
                            raise StopProvider(f"{exc}. Run paused after retries.") from None
                        finish(db, uid, "blocked", str(exc))
                        break
                    if isinstance(exc, Temporary):
                        time.sleep(2 ** attempt)
                else:
                    with db:
                        event(db, uid, role, provider, "verified", vote)
                    votes[role] = vote
                    break
            if role not in votes:
                break
        else:
            ruling = votes.get("arbiter", votes["reviewer_a"])
            outcome = {"accepted": "reviewed", "changes": "follow_up", "uncertain": "uncertain"}
            finish(db, uid, outcome[ruling["verdict"]], ruling["action"] or None)
