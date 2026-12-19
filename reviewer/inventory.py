"""Build the scope graph directly from Git objects. Never check out target files."""

import json
import os
import re
import sqlite3
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

LIMIT = 2 * 1024 * 1024
MAX_TEXT = 256 * 1024 * 1024
GITHUB = re.compile(r"(?:https://github\.com/)?([A-Za-z0-9][\w.-]*/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", re.ASCII)
PRIVATE = re.compile(
    r"(^|/)(?:\.env(?:\..*)?|\.npmrc|\.netrc|\.pypirc|id_(?:rsa|ed25519)|"
    r"credentials(?:\..*)?|.*\.(?:pem|p12|pfx|key|jks|kdbx))$", re.I
)
SECRET = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:sk-[\w-]{20,}|gh[pousr]_\w{20,}|"
    r"github_pat_\w{20,}|AKIA[A-Z0-9]{16})|(?:password|api[_-]?key|token|secret)[\"']?"
    r"\s*[:=]\s*[\"'][^\"'\n]{8,}[\"']|://[^/\s:@]+:[^/\s@]+@", re.I
)
# Line markers for declared interfaces. They imply neither deployment nor reachability.
MARKERS = {
    "http": r"(?:@\w+|\b(?:app|router|server|api|route|fastify|mux|http|r|s))\."
            r"(?:get|post|patch|put|delete|options|head|all|use|route|handlefunc|handle|map\w+)\s*\("
            r"|@(?:(?:get|post|put|delete|patch|request)mapping|controller|route|get|post|put|delete|patch)\b"
            r"|\[Http\w+|\b(?:path|re_path)\s*\(|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\b",
    "listener": r"\.(?:listen|listenandserve|bind|serve|accept|websocket)\s*\(|\bEXPOSE\s+\d",
    "rpc": r"^\s*(?:rpc\s+\w+|type\s+(?:Query|Mutation|Subscription)\b)|\bgrpc\.server\(",
    "event": r"\.(?:subscribe|consume|onmessage|add_event_handler)\s*\(|@(?:shared_task|celery.task|KafkaListener)\b",
    "cli": r"""__name__\s*==\s*['"]__main__|(?:func|fn|int|void)\s+main\s*\("""
           r"|(?:ArgumentParser|\.command|\.add_parser)\s*\(|^\s*\[project\.scripts\]",
    "deployment": r"^\s*(?:ports|ingress|entrypoint|containerPort|hostPort|LoadBalancer|"
                  r"publicAccess|on|permissions|webhook|paths)\s*:|^\s*kind:\s*(?:Ingress|Service)\b",
    "auth": r"\b(?:authorize|authenticate|verify_token|verifyToken|check_permission|"
            r"require_auth|permission_required|jwt\.verify|bcrypt\.compare|extractToken)\s*\(",
    "outbound": r"\b(?:fetch|requests\.(?:get|post|put|delete)|urllib\.request\.urlopen|"
                r"http\.Get|http\.Post|exec\.Command|subprocess\.(?:run|Popen))\s*\(",
    "storage": r"\b(?:execute|executescript|query|queryrow|raw|findOne|findMany|"
               r"collection|S3Client|PutObject|GetObject)\s*\(",
    "agent": r"\b(?:tool_call|function_call|tools|mcp|prompt|system_message|instructions)\s*[:=]",
}
MARKERS = {key: re.compile(pattern, re.I) for key, pattern in MARKERS.items()}

SCHEMA = """
CREATE TABLE scope(repo TEXT, revision TEXT, protocol INTEGER);
CREATE TABLE files(path TEXT PRIMARY KEY, oid TEXT, bytes INTEGER, gap TEXT);
CREATE TABLE units(id INTEGER PRIMARY KEY, path TEXT, start INTEGER, stop INTEGER,
                   source TEXT, markers TEXT, state TEXT DEFAULT 'pending', reason TEXT);
CREATE TABLE events(id INTEGER PRIMARY KEY, unit INTEGER, role TEXT, provider TEXT,
                    status TEXT, detail TEXT, time TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX by_unit ON events(unit, role, status);
CREATE UNIQUE INDEX one_vote ON events(unit, role) WHERE status='verified';
"""


def git(*args, cwd=None, timeout=120):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1")
    return subprocess.run(
        ["git", "--no-pager", "-c", "core.hooksPath=" + os.devnull, *args],
        cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=True, timeout=timeout,
    ).stdout


@contextmanager
def snapshot(repo):
    if re.search(r"[/\\]\.\.?[/\\]?$", repo) or repo.startswith(("\\\\", "//")):
        raise ValueError("Use an unambiguous repository name or trusted local path.")
    local = Path(repo)
    if local.is_dir():
        root = local.resolve()
        if not (root / ".git").exists() and not (root / "HEAD").is_file():
            raise ValueError("Choose a trusted Git root, not a subdirectory.")
        yield str(root), root
        return
    match = GITHUB.fullmatch(repo)
    if not match or match[1].split("/")[1] in (".", ".."):
        raise ValueError("Use owner/repo, a GitHub HTTPS URL without credentials, or a local Git root.")
    url = "https://github.com/" + match[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "snapshot.git"
        git("-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
            "clone", "--bare", "--depth=1", "--single-branch", "--no-tags",
            url + ".git", str(root), timeout=600)
        yield url, root


def chunks(lines, declared=()):
    start, size, markers = 1, 0, {}
    for number, line in enumerate(lines, 1):
        if number - start >= 120 or size + len(line) > 12000 or len(markers) >= 16:
            yield start, number - 1, markers
            start, size, markers = number, 0, {}
        size += len(line)
        tags = [tag for tag, pattern in MARKERS.items() if pattern.search(line)]
        if number in declared:
            tags.append("declared")
        if tags:
            markers[str(number)] = tags
    if lines:
        yield start, len(lines), markers


def classify(mode, path, size):
    if mode == b"160000":
        return "submodule"
    if mode == b"120000":
        return "symlink"
    if PRIVATE.search(path):
        return "sensitive path"
    if size > LIMIT:
        return "oversize"
    return None


def ingest(db, path, content, declared=()):
    if b"\0" in content:
        return "binary"
    if content.startswith(b"version https://git-lfs.github.com/spec/"):
        return "LFS pointer"
    try:
        lines = content.decode("utf-8-sig").splitlines()
    except UnicodeDecodeError:
        return "non-UTF-8"
    if any(len(line) > 12000 for line in lines):
        return "oversize line"
    if any(SECRET.search(line) for line in lines):
        return "possible credential"
    if any(n > len(lines) or not lines[n - 1].strip() for n in declared):
        raise ValueError("Interface manifest references a missing or blank line.")
    if not any(line.strip() for line in lines):
        return "empty"
    for start, stop, markers in chunks(lines, declared):
        section = lines[start - 1:stop]
        if any(line.strip() for line in section):
            db.execute("INSERT INTO units(path,start,stop,source,markers) VALUES(?,?,?,?,?)",
                       (path, start, stop, json.dumps(section), json.dumps(markers)))
    return None


def read_manifest(manifest):
    if not manifest:
        return {}
    data = json.loads(manifest.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not data:
        raise ValueError("Expected an object mapping Git paths to interface line numbers.")
    for path, numbers in data.items():
        if (not path or not isinstance(numbers, list) or not numbers
                or any(type(n) is not int or n < 1 for n in numbers)):
            raise ValueError("Use nonempty lists of positive interface line numbers.")
    return {path: set(numbers) for path, numbers in data.items()}


def plan(repo, folder, manifest=None):
    declared = read_manifest(manifest)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / "review.db"
    if target.exists():
        raise ValueError("Plan exists. Resume with run and no repository, or choose a new --out.")
    with snapshot(repo) as (name, root), tempfile.TemporaryDirectory(dir=folder) as work:
        rev = git("rev-parse", "--verify", "HEAD^{commit}", cwd=root).decode().strip()
        rows = git("ls-tree", "-rlz", "--full-tree", rev, cwd=root).split(b"\0")[:-1]
        if not rows or len(rows) > 100000:
            raise ValueError("Empty tree or more than 100,000 entries. No plan saved.")
        pending, total = [], 0
        temp = Path(work) / "review.db"
        db = sqlite3.connect(temp)
        try:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO scope VALUES(?,?,1)", (name, rev))
            for row in rows:
                meta, raw = row.split(b"\t", 1)
                mode, _, oid, length = meta.split()
                path = raw.decode("utf-8")
                size = 0 if length == b"-" else int(length)
                gap = classify(mode, path, size)
                if not gap and total + size > MAX_TEXT:
                    gap = "snapshot budget"
                db.execute("INSERT INTO files VALUES(?,?,?,?)", (path, oid.decode(), size, gap))
                if not gap:
                    pending.append((path, oid, size))
                    total += size

            # One batch process, with disk-backed pipes so neither end can deadlock.
            with tempfile.TemporaryFile() as requests, tempfile.TemporaryFile() as blobs:
                for _, oid, _ in pending:
                    requests.write(oid + b"\n")
                requests.seek(0)
                env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
                env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1")
                subprocess.run(["git", "cat-file", "--batch"], cwd=root, stdin=requests,
                               stdout=blobs, stderr=subprocess.PIPE, timeout=300, check=True, env=env)
                blobs.seek(0)
                for path, oid, size in pending:
                    if blobs.readline().split() != [oid, b"blob", str(size).encode()]:
                        raise ValueError("Git blob metadata mismatch.")
                    gap = ingest(db, path, blobs.read(size), declared.get(path, ()))
                    if not gap:
                        declared.pop(path, None)
                    if blobs.read(1) != b"\n":
                        raise ValueError("Incomplete Git snapshot.")
                    if gap:
                        db.execute("UPDATE files SET gap=? WHERE path=?", (gap, path))
            if declared:
                raise ValueError("Interface manifest references missing or excluded files. No plan saved.")
            db.commit()
        finally:
            db.close()
        # Publish only the fully committed snapshot. Never overwrite an existing run.
        os.link(temp, target)
