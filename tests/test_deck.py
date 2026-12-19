import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from reviewer import deck
from reviewer.protocol import Invalid


def audit_report():
    vote = {"verdict": "changes", "action": "Validate the path before opening a file.",
            "reachability": "The route appears reachable from a declared HTTP handler.",
            "slop": "No runtime test is present in the excerpt.",
            "evidence": [{"line": 7, "quote": "open(user_path)",
                          "assessment": "A caller-controlled path reaches file access."}]}
    return {"status": "scope_reviewed", "scope": {"repo": "test/repo", "revision": "a" * 40,
                                                  "protocol": 1},
            "counts": {"follow_up": 1, "gaps": 0}, "assets": [],
            "units": [{"id": 1, "path": "app.py", "start": 1, "stop": 12,
                       "state": "follow_up", "reason": vote["action"], "markers": {"7": ["http"]}}],
            "events": [{"id": 1, "unit": 1, "role": "arbiter", "status": "verified", "detail": vote}]}


def design():
    ref = "app.py:7"
    return {"finding_id": "F-000001",
            "classification": {"title": "Path handling", "summary": "Review <script>alert(1)</script> file access.",
                               "cwe": "CWE-22 (provisional)", "severity": "Undetermined",
                               "source_refs": [ref]},
            "exploration": {"title": "Input to file", "steps": [
                {"label": "Route", "detail": "Declared entry point.", "basis": "source", "source_ref": ref},
                {"label": "Open", "detail": "Path reaches file access.", "basis": "inference", "source_ref": ref}]},
            "patches": {"title": "Constrain the path", "changes": [
                {"change": "Resolve below an allowed root", "reason": "Limit file access.",
                 "validation": "Add a real route regression test.", "source_refs": [ref]}]}}


def checks(failed=None):
    return {name: {"result": "fail" if name == failed else "pass", "reason": "Checked against source evidence."}
            for name in deck.CHECK_NAMES}


class DeckTest(unittest.TestCase):
    def test_no_findings_yields_honest_result(self):
        report = audit_report()
        report["units"][0]["state"] = "reviewed"
        report["counts"]["follow_up"] = 0
        with tempfile.TemporaryDirectory() as tmp:
            state = deck.build(report, tmp, lambda ticket: self.fail("No model call expected"))
            self.assertEqual(state["items"], {})
            html = (Path(tmp) / "deck.html").read_text(encoding="utf-8")
            self.assertIn("No supported source findings", html)
            self.assertIn("does not describe the deployed system", html)

    def test_cli_runs_deck_after_source_review(self):
        root = Path(__file__).resolve().parents[1]
        fixture = root / "tests" / "fixture_agent.py"
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "source"
            out = Path(tmp) / "out"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            (repo / "module.txt").write_text("CHANGE", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@invalid",
                            "commit", "-qm", "fixture"], cwd=repo, check=True)
            result = subprocess.run([sys.executable, "-m", "reviewer", "run", str(repo),
                                     "--agent", str(fixture), "--out", str(out)],
                                    cwd=root, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertTrue((out / "deck.html").exists())
            self.assertEqual((out / "deck.html").read_text(encoding="utf-8").count('<section class="slide"'), 3)

    def test_fail_redesign_pass_and_render(self):
        seen = []

        def dispatch(ticket):
            seen.append(ticket["role"])
            if ticket["role"] == "deck_planner":
                return {"themes": [{"name": "File access", "rationale": "Path handling", "finding_ids": ["F-000001"]}]}
            if ticket["role"] == "deck_designer":
                return design()
            if seen.count("deck_reviewer") == 1:
                return {"finding_id": "F-000001", "verdict": "fail", "summary": "Qualify reachability.",
                        "checks": checks("claim_balance"),
                        "issues": [{"slide": "exploration", "kind": "overclaim",
                                    "detail": "The chain is inferred, not observed at runtime."}]}
            return {"finding_id": "F-000001", "verdict": "pass", "summary": "Claims are qualified.",
                    "checks": checks(), "issues": []}

        with tempfile.TemporaryDirectory() as tmp:
            state = deck.build(audit_report(), tmp, dispatch)
            self.assertEqual(state["items"]["F-000001"]["attempts"], 2)
            self.assertEqual(state["items"]["F-000001"]["status"], "approved")
            self.assertEqual(seen, ["deck_planner", "deck_designer", "deck_reviewer",
                                    "deck_designer", "deck_reviewer"])
            html = (Path(tmp) / "deck.html").read_text(encoding="utf-8")
            self.assertEqual(html.count('<section class="slide"'), 3)
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("No verified CVE mapping", html)
            self.assertIn("prefers-reduced-motion", html)

    def test_call_budget_resumes_at_reviewer(self):
        calls = []

        def dispatch(ticket):
            calls.append(ticket["role"])
            if ticket["role"] == "deck_planner":
                return {"themes": [{"name": "File access", "rationale": "Path handling", "finding_ids": ["F-000001"]}]}
            if ticket["role"] == "deck_designer":
                return design()
            return {"finding_id": "F-000001", "verdict": "pass", "summary": "Checked.",
                    "checks": checks(), "issues": []}

        with tempfile.TemporaryDirectory() as tmp:
            state = deck.build(audit_report(), tmp, dispatch, max_calls=2)
            self.assertEqual(state["items"]["F-000001"]["status"], "pending")
            self.assertFalse((Path(tmp) / "deck.html").exists())
            deck.build(audit_report(), tmp, dispatch)
            self.assertEqual(calls, ["deck_planner", "deck_designer", "deck_reviewer"])
            self.assertTrue((Path(tmp) / "deck.html").exists())

    def test_exact_refs_and_cve_provenance(self):
        finding = deck.findings_from_report(audit_report())[0]
        broken = design()
        broken["classification"]["source_refs"] = ["missing:9"]
        with self.assertRaises(Invalid):
            deck.check_design(broken, finding)
        invented = design()
        invented["classification"]["title"] = "CVE-2026-99999"
        with self.assertRaises(Invalid):
            deck.check_design(invented, finding)
        long_text = design()
        long_text["classification"]["summary"] = " ".join(["word"] * 26) + "."
        with self.assertRaises(Invalid):
            deck.check_design(long_text, finding)
        punctuation = design()
        punctuation["patches"]["changes"][0]["validation"] = "Run the test; inspect the result."
        with self.assertRaises(Invalid):
            deck.check_design(punctuation, finding)
        with self.assertRaises(Invalid):
            deck.check_review({"finding_id": "F-000001", "verdict": "pass",
                               "checks": checks("claim_balance"), "issues": [],
                               "summary": "Accepted."}, "F-000001")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cves.json"
            path.write_text(json.dumps({"F-000001": {"id": "CVE-2026-12345",
                                                        "source_url": "https://evil.example/test"}}))
            with self.assertRaises(ValueError):
                deck.read_cve_map(path, ["F-000001"])


if __name__ == "__main__":
    unittest.main()
