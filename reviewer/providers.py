"""Explicit provider selection. Never downgrade a Daybreak request."""

import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from .protocol import Invalid, SCHEMA

MAX_REPLY = 256 * 1024


class StopProvider(Exception):
    """Operator intervention is needed."""


class Temporary(Exception):
    """A retry may succeed."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def parse(raw):
    if len(raw) > MAX_REPLY:
        raise Invalid("response too large")
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise Invalid("expected a single JSON object") from None


def daybreak(ticket, model, timeout):
    key = os.environ.get("DAYBREAK_BLUE_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if not key:
        raise StopProvider("Set DAYBREAK_BLUE_API_KEY or OPENAI_API_KEY for a Blue-enabled project.")
    data = {
        "model": model, "store": False, "access_programs": {"cyber": "daybreak_blue"},
        "instructions": ticket["instructions"], "max_output_tokens": 8000,
        "input": json.dumps({k: v for k, v in ticket.items() if k not in ("instructions", "reply_schema")}),
        "text": {"format": {"type": "json_schema", "name": "factory_reply", "strict": True,
                            "schema": ticket.get("reply_schema", SCHEMA)}},
    }
    req = urllib.request.Request(
        "https://api.openai.com/v1/responses", data=json.dumps(data).encode(),
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as response:
            body = parse(response.read(MAX_REPLY + 1))
    except urllib.error.HTTPError as err:
        if err.code in (408, 429) or err.code >= 500:
            raise Temporary(f"Responses HTTP {err.code}") from None
        raise StopProvider(f"Responses HTTP {err.code}. Check Blue project access, schema and model.") from None
    except OSError:
        raise Temporary("Responses connection failed") from None
    try:
        if body.get("access_programs") != {"cyber": "daybreak_blue"}:
            raise StopProvider("API did not confirm Daybreak Blue.")
        if body["status"] != "completed":
            raise Invalid("incomplete response")
        parts = [p for msg in body["output"] if msg["type"] == "message" for p in msg["content"]]
        if len(parts) != 1 or parts[0]["type"] != "output_text":
            raise Invalid("no single review returned")
        return parse(parts[0]["text"])
    except (KeyError, AttributeError, TypeError):
        raise Invalid("malformed Responses envelope") from None


def agent(ticket, executable, timeout):
    # Never use a shell, agent-selected arguments, or the repository as cwd.
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "USERPROFILE", "HOME", "TEMP",
                            "TMP", "APPDATA", "LOCALAPPDATA", "CODEX_HOME", "LANG", "PATHEXT"}}
    env["PYTHONUTF8"] = "1"
    with tempfile.TemporaryDirectory() as work:
        output = Path(work) / "reply.json"
        if executable:
            command = [str(executable)]
            if executable.suffix.lower() == ".py":
                command.insert(0, sys.executable)
        else:
            schema = Path(work) / "schema.json"
            schema.write_text(json.dumps(ticket.get("reply_schema", SCHEMA)), encoding="utf-8")
            command = ["codex", "exec", "--ephemeral", "--ignore-user-config",
                       "--sandbox", "read-only", "--skip-git-repo-check",
                       "--cyber-access-program", "daybreak_blue",
                       "--output-schema", str(schema), "--output-last-message", str(output), "-"]
        try:
            with tempfile.TemporaryFile() as stream:
                result = subprocess.run(command, cwd=work, env=env, timeout=timeout,
                                        input=json.dumps(ticket).encode(), stdout=stream,
                                        stderr=subprocess.DEVNULL)
                if result.returncode:
                    raise StopProvider(f"Agent exited {result.returncode}. Check executable, login and access.")
                if executable:
                    stream.seek(0)
                    return parse(stream.read(MAX_REPLY + 1))
                with output.open("rb") as response:
                    return parse(response.read(MAX_REPLY + 1))
        except subprocess.TimeoutExpired:
            raise Temporary("agent timed out") from None
        except OSError:
            raise StopProvider("Cannot start agent or read its reply.") from None
