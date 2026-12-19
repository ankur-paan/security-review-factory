"""Export two graphs linked by unit IDs and a self-contained offline report."""

import json
import os
from collections import Counter
from html import escape
from pathlib import Path
from tempfile import NamedTemporaryFile


CLOSED = {"reviewed", "follow_up"}


def collect(db):
    scope = dict(db.execute("SELECT * FROM scope").fetchone())
    files = {}
    for row in db.execute("SELECT * FROM files ORDER BY path"):
        files[row["path"]] = {**dict(row), "units": []}
    counts = Counter()
    units = {}
    for row in db.execute("SELECT id,path,start,stop,markers,state,reason FROM units ORDER BY id"):
        unit = dict(row)
        unit["markers"] = json.loads(row["markers"])
        units[row["id"]] = unit
        files[row["path"]]["units"].append(row["id"])
        counts[row["state"]] += 1
        counts["markers"] += len(unit["markers"])
        if row["state"] in CLOSED:
            counts["covered"] += 1
            counts["markers_covered"] += len(unit["markers"])
    for file in files.values():
        if file["gap"] == "empty":
            counts["empty"] += 1
        elif file["gap"] or not file["units"]:
            counts["gaps"] += 1
        elif all(units[n]["state"] in CLOSED for n in file["units"]):
            counts["files_covered"] += 1
    events = []
    for row in db.execute("SELECT * FROM events ORDER BY id"):
        events.append({**dict(row), "detail": json.loads(row["detail"])})
        if row["status"] == "dispatched":
            counts["calls"] += 1
    # Candidate exposure ledger. A marker is a source declaration, not a deployed asset.
    verified_by_unit = {}
    for event in events:
        if event["status"] == "verified":
            verified_by_unit.setdefault(event["unit"], []).append(event["id"])
    exposures = [
        {"path": unit["path"], "line": int(line), "kinds": kinds,
         "unit": unit["id"], "state": unit["state"],
         "verified_vote_ids": verified_by_unit.get(unit["id"], [])}
        for unit in units.values() for line, kinds in unit["markers"].items()
    ]
    counts.update(files=len(files), units=len(units))
    status = "pending" if counts["pending"] else "incomplete"
    if units and not counts["gaps"] and counts["covered"] == len(units):
        status = "scope_reviewed"
    keys = ("files files_covered empty gaps units covered markers markers_covered pending "
            "blocked uncertain follow_up reviewed calls").split()
    return dict(scope=scope, status=status, counts={k: counts[k] for k in keys},
                assets=list(files.values()), units=list(units.values()),
                exposures=exposures, events=events)


STYLE = """
body{margin:0;background:#f4f6f8;color:#142935;font:16px/1.55 system-ui,sans-serif}
main{max-width:1040px;margin:auto;padding:42px 5%;overflow-wrap:anywhere}
h1{font-size:clamp(2rem,5vw,3.2rem);letter-spacing:-.045em;margin:0}
h2{margin-top:2rem;letter-spacing:-.03em}
small,b{color:#006455} code{font-size:14px} small{letter-spacing:.1em;font-weight:700}
section{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:10px;margin:24px 0}
article,details,aside{padding:16px;background:white;border:1px solid #d7e0e5;border-radius:9px}
strong{display:block;font-size:1.65rem;font-variant-numeric:tabular-nums}
aside{border-left:4px solid #c47b28;margin:8px 0}summary{cursor:pointer}
details{margin:8px 0}p{margin:8px 0}li{margin:6px 0}a{color:#005f60}
"""


def html(data):
    scope, c = data["scope"], data["counts"]
    parts = [
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        f'<title>Review coverage</title><style>{STYLE}</style><main>',
        f'<small>REVIEW FACTORY &nbsp; / &nbsp; {data["status"].upper().replace("_"," ")}</small>',
        f'<h1>Review coverage</h1><p>{escape(scope["repo"])}<br><code>{scope["revision"]}</code></p>',
        '<section>',
    ]
    for title, value in [
        ("Files reviewed", f'{c["files_covered"]} / {c["files"]}'),
        ("Sections reviewed", f'{c["covered"]} / {c["units"]}'),
        ("Marked lines reviewed", f'{c["markers_covered"]} / {c["markers"]}'),
        ("Follow-ups", c["follow_up"]), ("File gaps", c["gaps"]),
    ]:
        parts.append(f"<article>{title}<strong>{value}</strong></article>")
    parts += [f'<p>{c["pending"]} pending · {c["blocked"]} blocked · {c["uncertain"]} uncertain · '
              f'{c["empty"]} empty files · {c["calls"]} dispatches</p>',
              '<p>Coverage counts completed source reviews, including follow-ups. Markers are '
              'heuristic declarations. Deployment, runtime behavior and safety remain unverified.</p>',
              '<h2>Actions and gaps</h2>']
    for file in data["assets"]:
        if file["gap"] and file["gap"] != "empty":
            parts.append(f'<aside>{escape(file["path"])} · {escape(file["gap"])}</aside>')
    for unit in data["units"]:
        if unit["state"] in ("blocked", "uncertain", "follow_up"):
            parts.append(f'<aside><a href="#u{unit["id"]}">{escape(unit["path"])} · '
                         f'{unit["start"]}–{unit["stop"]}</a> · {unit["state"]}'
                         f'<p>{escape(unit["reason"] or "")}</p></aside>')
    if not sum(c[k] for k in ("gaps", "blocked", "uncertain", "follow_up")):
        parts.append("<p>No actions recorded so far.</p>")
    parts.append("<h2>Candidate exposure points</h2>")
    if not data["exposures"]:
        parts.append("<p>No source markers found. This does not prove the software has no exposed interfaces.</p>")
    for item in data["exposures"]:
        parts.append(f'<p><a href="#u{item["unit"]}">{escape(item["path"])}:{item["line"]}</a> · '
                     f'{escape(", ".join(item["kinds"]))} · {escape(item["state"])}</p>')
    parts.append("<h2>Evidence by section</h2>")
    reviews = {}
    for event in data["events"]:
        if event["status"] == "verified":
            reviews.setdefault(event["unit"], []).append(event)
    for unit in data["units"]:
        uid = unit["id"]
        parts.append(f'<details id="u{uid}"><summary>{escape(unit["path"])} · '
                     f'{unit["start"]}–{unit["stop"]} · <b>{unit["state"]}</b></summary>')
        for line, kinds in unit["markers"].items():
            parts.append(f'<p>Line {line} · {", ".join(kinds)}</p>')
        for event in reviews.get(uid, []):
            vote = event["detail"]
            parts.append(f'<h3>{event["role"]} · {vote["verdict"]}</h3>')
            for key in ("reachability", "slop", "action"):
                if vote[key]:
                    parts.append(f'<p>{escape(vote[key])}</p>')
            parts.append("<ul>")
            for item in vote["evidence"]:
                parts.append(f'<li>Line {item["line"]} · <code>{escape(item["quote"])}</code> '
                             f'— {escape(item["assessment"])}</li>')
            parts.append("</ul>")
        parts.append("</details>")
    return "\n".join(parts + ["</main>"])


def export(db, folder):
    report = collect(db)
    for name, content in (("report.json", json.dumps(report, indent=2)),
                          ("exposures.json", json.dumps(report["exposures"], indent=2)),
                          ("report.html", html(report))):
        with NamedTemporaryFile(mode="w", dir=folder, encoding="utf-8", delete=False) as stream:
            stream.write(content)
        os.replace(stream.name, folder / name)
    print(report["status"], json.dumps(report["counts"]))
    print(Path(folder / "report.html").resolve())
    return report
