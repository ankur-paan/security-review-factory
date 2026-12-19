import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from reviewer import engine, inventory, providers
from reviewer.protocol import Invalid, verify

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "tests/fixture_agent.py"


class FactoryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "source"
        self.out = self.root / "review"
        self.repo.mkdir()
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "user.name=Test", "-c", "user.email=test@invalid",
                                        "-c", "commit.gpgSign=false", "-c", "core.autocrlf=false",
                                        *args], cwd=self.repo).decode().strip()

    def commit(self, **files):
        for name, value in files.items():
            (self.repo / name).write_bytes(value if isinstance(value, bytes) else value.encode())
        self.git("add", "-f", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def cli(self, *args, code=0):
        if args and args[0] == "run":
            args = (*args, "--no-deck")
        result = subprocess.run([sys.executable, "-m", "reviewer", *args, "--out", self.out],
                                cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(code, result.returncode, result.stdout + result.stderr)
        return result

    def report(self):
        return json.loads((self.out / "report.json").read_text())

    def test_resume_pinned_tree_and_preserve_votes(self):
        rev = self.commit(**{"app.py": '@app.get("/hello")\ndef hello(): return "<script>"'})
        self.cli("plan", self.repo)
        self.cli("plan", self.repo, code=3)
        self.commit(**{"app.py": "BAD"})
        self.cli("run", "--agent", AGENT, "--max-calls", "1", code=2)
        self.assertEqual(self.report()["counts"]["covered"], 0)
        self.cli("run", "--agent", AGENT)
        self.cli("run", "--agent", AGENT)
        self.cli("status")
        report = self.report()
        self.assertEqual(report["scope"]["revision"], rev)
        self.assertEqual(report["counts"]["markers_covered"], 1)
        self.assertEqual(report["counts"]["calls"], 2)
        self.assertEqual(report["status"], "scope_reviewed")
        html = (self.out / "report.html").read_text(encoding="utf-8")
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)

    def test_split_vote_and_uncertainty(self):
        self.commit(a="CHANGE")
        self.cli("run", self.repo, "--agent", AGENT, code=1)
        report = self.report()
        self.assertEqual(report["counts"]["follow_up"], 1)
        self.assertEqual(report["counts"]["calls"], 3)
        self.assertEqual(report["events"][-2]["role"], "arbiter")

    def test_uncertain_is_a_gap(self):
        self.commit(a="UNSURE")
        self.cli("run", self.repo, "--agent", AGENT, code=2)
        self.assertEqual(self.report()["counts"]["uncertain"], 1)
        self.assertEqual(self.report()["status"], "incomplete")

    def test_errors_do_not_hide_other_work(self):
        self.commit(a="BAD", b="MISS\nrouter.get('sample')", c="fn main() {}")
        self.cli("run", self.repo, "--agent", AGENT, "--attempts", "2", code=2)
        counts = self.report()["counts"]
        self.assertEqual((counts["blocked"], counts["covered"], counts["calls"]), (2, 1, 6))
        self.cli("run", "--agent", AGENT, code=2)
        self.assertEqual(self.report()["counts"], counts)
        self.cli("run", "--agent", AGENT, "--retry-blocked", "--attempts", "1", code=2)
        self.assertEqual(self.report()["counts"]["calls"], 8)

    def test_exclusions_and_blank_files(self):
        self.commit(**{".env": "not sent", "secret.txt": 'password = "private-value"',
                       "large": b"a" * (inventory.LIMIT + 1), "binary": b"\x00x",
                       "lfs": "version https://git-lfs.github.com/spec/v1",
                       "blank": "  \n", "nontext": b"\xff", "a": "text"})
        self.cli("run", self.repo, "--agent", AGENT, code=2)
        counts = self.report()["counts"]
        self.assertEqual((counts["gaps"], counts["empty"], counts["covered"]), (6, 1, 1))
        self.assertNotIn(b"private-value", (self.out / "review.db").read_bytes())
        self.assertEqual(inventory.classify(b"120000", "link", 0), "symlink")
        self.assertEqual(inventory.classify(b"160000", "mod", 0), "submodule")

    def test_writer_exclusion(self):
        with engine.writer(self.root):
            with self.assertRaises(ValueError), engine.writer(self.root):
                pass
        with engine.writer(self.root):
            pass

    def test_unavailable_provider_preserves_pending(self):
        self.commit(a="text")
        self.cli("plan", self.repo)
        with closing(sqlite3.connect(self.out / "review.db")) as db:
            db.row_factory = sqlite3.Row

            def unavailable(ticket):
                raise providers.Temporary("timeout")

            with self.assertRaises(providers.StopProvider):
                engine.run(db, "fixture", unavailable, attempts=1)
        self.cli("status", code=2)
        self.assertEqual(self.report()["counts"]["pending"], 1)
        self.cli("run", "--agent", AGENT)

    def test_markers_and_chunk_limits(self):
        self.assertTrue(inventory.MARKERS["cli"].search("fn main() {}"))
        self.assertTrue(inventory.MARKERS["cli"].search("argparse.ArgumentParser()"))
        lines = ['if __name__ == "__main__":', "EXPOSE 8080", "rpc Echo()", "ports:",
                 "queue.subscribe('a')", "app.get('/')"] * 40
        pieces = list(inventory.chunks(lines))
        self.assertEqual(sum(stop - start + 1 for start, stop, _ in pieces), len(lines))
        self.assertTrue(all(len(markers) <= 16 for _, _, markers in pieces))
        self.assertEqual(sum(len(m) for _, _, m in pieces), len(lines))

    def test_url_scope(self):
        for bad in ["https://example.org/a/b", "https://key@github.com/o/r", "owner/..", "--help"]:
            with self.assertRaises(ValueError), inventory.snapshot(bad):
                pass

    def test_manual_declarations_require_real_lines(self):
        self.commit(module="register_custom_service()\n\n")
        manifest = self.root / "interfaces.json"
        for data in ({"module": [2]}, {"other": [1]}, {"module": [False]}):
            manifest.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                inventory.plan(str(self.repo), self.out, manifest)
            self.assertFalse((self.out / "review.db").exists())
        manifest.write_text(json.dumps({"module": [1]}))
        self.cli("run", self.repo, "--interfaces", manifest, "--agent", AGENT)
        self.assertEqual(self.report()["units"][0]["markers"], {"1": ["declared"]})

    def test_protocol_rejects_unbound_reviews(self):
        ticket = dict(ticket="1", role="reviewer_a", path="a", markers={}, lines={"1": "abc"})
        vote = dict(ticket="1", role="reviewer_a", files_read=["a"], reachability="a", slop="b",
                    verdict="accepted", action="", evidence=[dict(line=1, quote="abc", assessment="c")])
        verify(ticket, vote)
        for field, value in [("ticket", "2"), ("role", "arbiter"), ("files_read", []),
                             ("reachability", ""), ("slop", " "), ("verdict", "changes"),
                             ("evidence", []), ("unknown", True)]:
            with self.assertRaises(Invalid):
                verify(ticket, {**vote, field: value})


class BlueContractTest(unittest.TestCase):
    @patch.dict(os.environ, {"DAYBREAK_BLUE_API_KEY": "test-only"})
    @patch("urllib.request.build_opener")
    def test_wire_contract_and_no_downgrade(self, opener):
        transport = opener.return_value
        body = dict(status="completed", access_programs={"cyber": "daybreak_blue"},
                    output=[dict(type="message", content=[dict(type="output_text", text='{"test":true}')])])
        transport.open.return_value = io.BytesIO(json.dumps(body).encode())
        reply = providers.daybreak({"instructions": "example"}, "gpt-5.6-sol", 3)
        self.assertEqual(reply, {"test": True})
        req = transport.open.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.openai.com/v1/responses")
        self.assertEqual(json.loads(req.data)["access_programs"], body["access_programs"])
        self.assertFalse(json.loads(req.data)["store"])
        body["access_programs"] = None
        transport.open.return_value = io.BytesIO(json.dumps(body).encode())
        with self.assertRaises(providers.StopProvider):
            providers.daybreak({"instructions": "example"}, "gpt-5.6-sol", 3)
        for code, error in [(403, providers.StopProvider), (429, providers.Temporary)]:
            transport.open.side_effect = urllib.error.HTTPError(req.full_url, code, "", {}, None)
            with self.assertRaises(error):
                providers.daybreak({"instructions": "example"}, "gpt-5.6-sol", 3)
