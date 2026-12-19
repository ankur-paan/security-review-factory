"""Plan, resume, and export a pinned source review."""

import argparse
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

from . import deck, inventory, report
from .engine import run, writer
from .providers import StopProvider, Temporary, agent, daybreak


def open_db(folder):
    path = folder / "review.db"
    if not path.is_file():
        raise ValueError(f"No plan at {path}. Run plan first.")
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    if db.execute("SELECT protocol FROM scope").fetchone()[0] != 1:
        db.close()
        raise ValueError("Unsupported plan protocol.")
    return closing(db)


def parser():
    p = argparse.ArgumentParser(prog="python -m reviewer")
    sub = p.add_subparsers(dest="command", required=True)
    plan = sub.add_parser("plan", help="snapshot a GitHub repository at its current commit")
    plan.add_argument("repo", help="owner/repo, GitHub HTTPS URL, or trusted local Git root")
    review = sub.add_parser("run", help="resume the durable review until no pending unit remains")
    review.add_argument("repo", nargs="?", help="omit for an existing plan")
    mode = review.add_mutually_exclusive_group()
    mode.add_argument("--provider", choices=("daybreak", "agent", "codex"))
    mode.add_argument("--daybreak", dest="provider", action="store_const", const="daybreak")
    mode.add_argument("--codex", dest="provider", action="store_const", const="codex")
    review.add_argument("--model", help="Blue API model (default gpt-5.6-sol)")
    review.add_argument("--agent", type=Path, help="executable receiving a JSON ticket on stdin")
    review.add_argument("--attempts", type=int, default=3, choices=range(1, 6))
    review.add_argument("--timeout", type=int, default=180)
    review.add_argument("--max-calls", type=int, help="optional spending cap; resume later")
    review.add_argument("--retry-blocked", action="store_true")
    review.add_argument("--no-deck", action="store_true", help="stop after source review")
    review.add_argument("--cve-map", type=Path, help="operator-supplied CVE metadata for the final deck")
    review.add_argument("--deck-max-rounds", type=int, default=4)
    exp = sub.add_parser("report", aliases=["status"], help="regenerate the offline HTML and JSON report")
    presentation = sub.add_parser("deck", help="plan, design and review three slides per finding")
    presentation.add_argument("--provider", choices=("daybreak", "agent", "codex"), required=True)
    presentation.add_argument("--agent", type=Path, help="trusted executable for --provider agent")
    presentation.add_argument("--model", default="gpt-5.6-sol")
    presentation.add_argument("--timeout", type=int, default=180)
    presentation.add_argument("--max-calls", type=int)
    presentation.add_argument("--max-rounds", type=int, default=4)
    presentation.add_argument("--retry-blocked", action="store_true")
    presentation.add_argument("--cve-map", type=Path, help="operator-supplied CVE IDs and official URLs")
    for command in (plan, review, exp, presentation):
        command.add_argument("--out", type=Path, default=Path(".factory/review"))
    for command in (plan, review):
        command.add_argument("--interfaces", type=Path, help="JSON map of paths to declared interface lines")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    args.out = args.out.resolve()
    try:
        if args.command == "plan":
            inventory.plan(args.repo, args.out, args.interfaces)
            with open_db(args.out) as db:
                result = report.export(db, args.out)
            print("Base calls for two reviews per section:", 2 * result["counts"]["units"])
            return 0
        elif args.command == "run":
            if (args.timeout < 1 or args.deck_max_rounds < 1
                    or args.max_calls is not None and args.max_calls < 1):
                raise ValueError("Timeout, deck-max-rounds and max-calls must be positive.")
            if not args.provider and args.agent:
                args.provider = "agent"
            if not args.provider:
                raise ValueError("Select --daybreak, --codex or --agent PATH.")
            if args.provider != "agent" and args.agent:
                raise ValueError("--agent requires --provider agent.")
            if args.provider != "daybreak" and args.model:
                raise ValueError("--model applies only to the Daybreak API.")
            if args.provider == "agent" and not args.agent:
                raise ValueError("Specify --agent PATH or choose --codex.")
            if args.agent:
                args.agent = args.agent.resolve(strict=True)
                if not args.agent.is_file() or args.agent.suffix.lower() in (".bat", ".cmd"):
                    raise ValueError("Choose a trusted executable or .py file.")
            if args.repo:
                inventory.plan(args.repo, args.out, args.interfaces)
            elif args.interfaces:
                raise ValueError("Declare interface lines when creating the plan.")
            args.model = args.model or "gpt-5.6-sol"
            provider = {"daybreak": "daybreak/" + args.model, "codex": "codex/daybreak_blue",
                        "agent": "agent/" + (args.agent.name if args.agent else "")}[args.provider]
            with open_db(args.out) as db, writer(args.out):
                def dispatch(ticket):
                    if args.provider == "daybreak":
                        return daybreak(ticket, args.model, args.timeout)
                    return agent(ticket, args.agent, args.timeout)

                before_calls = db.execute("SELECT count(*) FROM events WHERE status='dispatched'").fetchone()[0]
                try:
                    run(db, provider, dispatch, args.max_calls, args.attempts, args.retry_blocked)
                finally:
                    result = report.export(db, args.out)
                if not args.no_deck and result["status"] == "scope_reviewed":
                    used_calls = result["counts"]["calls"] - before_calls
                    remaining = None if args.max_calls is None else max(0, args.max_calls - used_calls)
                    state = deck.build(result, args.out, dispatch, cve_map=args.cve_map,
                                       max_rounds=args.deck_max_rounds, max_calls=remaining)
                    if not all(item["status"] == "approved" for item in state["items"].values()):
                        print("Presentation pending. Resume with the deck command.")
                        return 2
        elif args.command == "deck":
            if args.timeout < 1 or args.max_rounds < 1 or args.max_calls is not None and args.max_calls < 1:
                raise ValueError("Timeout, max-rounds and max-calls must be positive.")
            if args.provider == "agent":
                if not args.agent:
                    raise ValueError("--provider agent requires --agent PATH.")
                args.agent = args.agent.resolve(strict=True)
                if not args.agent.is_file() or args.agent.suffix.lower() in (".bat", ".cmd"):
                    raise ValueError("Choose a trusted executable or .py file.")
            elif args.agent:
                raise ValueError("--agent requires --provider agent.")
            with open_db(args.out) as db, writer(args.out):
                result = report.export(db, args.out)
                dispatch = (lambda ticket: daybreak(ticket, args.model, args.timeout)
                            if args.provider == "daybreak" else agent(ticket, args.agent, args.timeout))
                state = deck.build(result, args.out, dispatch, cve_map=args.cve_map,
                                   max_rounds=args.max_rounds, max_calls=args.max_calls,
                                   retry_blocked=args.retry_blocked)
                ready = all(item["status"] == "approved" for item in state["items"].values())
                print("deck ready" if ready else "deck pending", args.out / "deck.html")
                return 0 if ready else 2
        else:
            with open_db(args.out) as db:
                db.execute("BEGIN")
                result = report.export(db, args.out)
        # Source completion is not a guarantee about deployment or unscanned assets.
        if result["status"] != "scope_reviewed":
            return 2
        return 1 if result["counts"]["follow_up"] else 0
    except KeyboardInterrupt:
        print("Interrupted. Resume with the same --out and no repository.", file=sys.stderr)
        return 130
    except subprocess.CalledProcessError as exc:
        print(f"Git failed ({exc.returncode}). Check repository access and HEAD.", file=sys.stderr)
        return 3
    except (StopProvider, Temporary, ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
