"""Protocol fixture for CLI tests only. Not a review provider."""
import json
import sys

ticket = json.load(sys.stdin)
if ticket["role"].startswith("deck_"):
    payload = ticket["payload"]
    if ticket["role"] == "deck_planner":
        print(json.dumps({"themes": [{"name": "Code review", "rationale": "Supported source actions",
                                      "finding_ids": [f["id"] for f in payload["findings"]]}]}))
    elif ticket["role"] == "deck_designer":
        f = payload["finding"]
        ref = f["evidence"][0]["ref"]
        print(json.dumps({"finding_id": f["id"],
                          "classification": {"title": "Source finding", "summary": f["action"],
                                             "cwe": "Unclassified", "severity": "Undetermined",
                                             "source_refs": [ref]},
                          "exploration": {"title": "Source chain", "steps": [
                              {"label": "Entry", "detail": f["reachability"], "basis": "source", "source_ref": ref},
                              {"label": "Decision", "detail": f["action"], "basis": "proposed", "source_ref": "none"}]},
                          "patches": {"title": "Proposed repair", "changes": [
                              {"change": f["action"], "reason": "Address the finding",
                               "validation": "Run a regression test", "source_refs": [ref]}]}}))
    else:
        print(json.dumps({"finding_id": payload["finding"]["id"], "verdict": "pass",
                          "checks": {name: {"result": "pass", "reason": "Fixture check only."}
                                     for name in ("theme", "cve", "classification", "reachability", "exploration",
                                                  "patches", "claim_balance", "language")},
                          "issues": [], "summary": "Fixture acceptance only."}))
    raise SystemExit(0)
lines = ticket["lines"]
role = ticket["role"]
assert bool(ticket["prior_votes"]) == (role == "arbiter")
evidence = [
    {"line": int(key), "quote": text[:80], "assessment": "Source anchor for protocol test."}
    for key, text in lines.items() if text.strip()
][:32]
if "BAD" in lines.values():
    evidence[0]["quote"] = "absent from source"
if "MISS" in lines.values():
    evidence = evidence[:1]
verdict = "accepted"
if "CHANGE" in lines.values() and role != "reviewer_a":
    verdict = "changes"
if "UNSURE" in lines.values():
    verdict = "uncertain"
print(json.dumps(dict(
    ticket=ticket["ticket"], role=role, files_read=[ticket["path"]], verdict=verdict,
    reachability="Test entry", slop="Test quality", evidence=evidence,
    action="" if verdict == "accepted" else "Test action",
)))
