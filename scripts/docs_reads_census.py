#!/usr/bin/env python3
"""Find the unit test files that never touch documentation (test/_docs_only.py).

``trace K N OUT`` runs part K of N of the unit test files, each alone in its own pytest
process under ``strace -f`` (Linux only), and writes what every process of that run opened,
looked up or listed among the documentation paths (``may_be_documentation`` and
``holds_documentation`` in ``scripts/ci_changed_paths.py``). An empty test file runs first:
what pytest itself touches on the way to any test does not count against a test file.

``combine FOLDER`` reads the parts and writes ``test/docs_only_skip.txt``: the test files
that passed and touched no documentation, each with its git blob hash.

The workflow ``Docs reads census`` runs both. Commit the list it uploads.
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from test._docs_only import DIGEST_PREFIX, SKIP_FILE, blob_hash  # noqa: E402

from scripts.ci_changed_paths import (  # noqa: E402
    documentation_digest,
    holds_documentation,
    may_be_documentation,
)

# The paths of the Unit Tests step in ci.yml, and what it ignores.
ROOTS = (
    "test",
    "examples/basics/workflow/tests",
    "examples/basics/skills/tests",
    "examples/deploy/ec2/tests",
)
IGNORED = ("test/e2e/", "test/providers/test_kiro_cli_integration.py")
BASELINE = "test/test_zz_docs_reads_baseline.py"
TRACE = "trace=%file,fchdir,clone,clone3,fork,vfork"
SECONDS_LIMIT = 1500

_LINE = re.compile(r"^(\d+)\s+(.*)$")
_CALL = re.compile(r"^(\w+)\((.*)$")
_RESUMED = re.compile(r"^<\.\.\. (\w+) resumed>(.*)$")
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
_DIRFD = re.compile(r"^(?:AT_FDCWD|\d+<([^>]*)>|\d+)")
_RESULT = re.compile(r"\)\s+= (-?\d+|\?)")
_OPENS = frozenset({"open", "openat", "openat2", "creat"})
_FORKS = frozenset({"clone", "clone3", "fork", "vfork"})
_UNFINISHED = "<unfinished ...>"


def test_files() -> list[str]:
    """Every test file of the Unit Tests step, the slowest first so the parts are even."""
    tracked = subprocess.check_output(
        ["git", "ls-files", "--", *ROOTS], cwd=REPO, text=True
    ).splitlines()
    files = [
        path
        for path in tracked
        if Path(path).name.startswith("test_")
        and path.endswith(".py")
        and not path.startswith(IGNORED)
    ]
    times = json.loads((REPO / "test/unit_test_times.json").read_text())
    return sorted(files, key=lambda path: (-times.get(path, [1.0])[0], path))


def _unescape(text: str) -> str:
    try:
        return text.encode("latin-1", "backslashreplace").decode("unicode_escape")
    except UnicodeError:
        return text


def touched(log: Path, repo: Path = REPO) -> Counter[str]:
    """How often the traced processes touched each documentation path: ``kind path`` -> count.

    ``kind`` is ``open``, ``look`` (stat, access, readlink; a failed open or lookup too: a test
    that checks a page is absent depends on it) or ``list`` (a folder opened as one). Relative
    paths follow each pid's working directory through chdir, fchdir and clone; a pid whose
    parent is not known yet starts in the checkout.
    """
    root = str(repo)
    cwd: dict[str, str] = {}
    pending: dict[str, str] = {}
    found: Counter[str] = Counter()
    with log.open(errors="replace") as handle:
        for raw in handle:
            match = _LINE.match(raw.rstrip("\n"))
            if not match:
                continue
            pid, rest = match.groups()
            if rest.endswith(_UNFINISHED):
                pending[pid] = rest[: -len(_UNFINISHED)]
                continue
            resumed = _RESUMED.match(rest)
            if resumed:
                rest = pending.pop(pid, resumed.group(1) + "(") + resumed.group(2)
            call = _CALL.match(rest)
            if not call:
                continue
            name, args = call.groups()
            result = _RESULT.search(args)
            value = result.group(1) if result else "?"
            ok = value != "?" and not value.startswith("-")
            if name in _FORKS:
                if ok and value != "0":
                    cwd.setdefault(value, cwd.get(pid, root))
                continue
            dirfd = _DIRFD.match(args)
            base = dirfd.group(1) if dirfd else None
            if name == "fchdir":
                if ok and base:
                    cwd[pid] = base
                continue
            strings = [_unescape(item) for item in _STRING.findall(args)]
            if not strings:
                continue
            here = cwd.get(pid, root)
            if name == "chdir":
                if ok:
                    cwd[pid] = os.path.normpath(os.path.join(here, strings[0]))
                continue
            if name in ("execve", "execveat"):
                continue
            listing = name in _OPENS and "O_DIRECTORY" in args
            # rename, link and symlink name two paths; every other call names one.
            paths = strings[:2] if name.startswith(("rename", "link", "symlink")) else strings[:1]
            for path in paths:
                path = os.path.normpath(os.path.join(base or here, path))
                if not path.startswith(root + os.sep):
                    continue
                rel = path[len(root) + 1 :]
                if listing:
                    if ok and holds_documentation(rel):
                        found[f"list {rel}"] += 1
                elif may_be_documentation(rel):
                    found[f"{'open' if name in _OPENS and ok else 'look'} {rel}"] += 1
    return found


def _run_traced(path: str, folder: Path, python: str, seccomp: bool) -> tuple[str | None, str]:
    """Run one test file under strace; return pytest's exit code and how the run ended."""
    log, done = folder / "strace.log", folder / "rc"
    pytest_run = (
        f'"{python}" -m pytest "{path}" -m "not e2e" --no-cov -p no:cacheprovider -q '
        f'> "{folder}/pytest.log" 2>&1; echo $? > "{done}"'
    )
    command = ["strace", "-f", "-qq", "-y", "-s", "64", "-e", TRACE, "-e", "signal=none"]
    if seccomp:
        command.append("--seccomp-bpf")
    command += ["-o", str(log), "--", "bash", "-c", pytest_run]
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("CAO_TEST_PART", "CAO_DOCS_", "CAO_MUST_RUN", "PYTEST_ADDOPTS"))
    }
    start = time.time()
    process = subprocess.Popen(command, cwd=REPO, env=env, start_new_session=True)
    state = "exited"
    while process.poll() is None:
        if done.exists():
            # pytest is finished. A daemon it left behind (tmux) must not hold strace.
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                state = "left processes behind"
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            break
        if time.time() - start > SECONDS_LIMIT:
            state = "timed out"
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            break
        time.sleep(0.5)
    return (done.read_text().strip() if done.exists() else None), state


def trace_one(path: str, out: Path, python: str, seccomp: bool) -> dict[str, Any]:
    folder = out / path.replace("/", "__")
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    start = time.time()
    code, state = _run_traced(path, folder, python, seccomp)
    log = folder / "strace.log"
    found = touched(log) if log.exists() else Counter()
    log.unlink(missing_ok=True)
    output = (folder / "pytest.log").read_text(errors="replace").strip().splitlines()
    result = {
        "file": path,
        "blob": blob_hash(REPO / path),
        "rc": code,
        "state": state,
        "seconds": round(time.time() - start, 1),
        "last_line": output[-1] if output else "",
        "touched": dict(found),
    }
    (folder / "result.json").write_text(json.dumps(result))
    print(f"{result['seconds']:7.1f}s rc={code} {path}: {result['last_line']}", flush=True)
    return result


def trace(part: int, parts: int, out: Path, jobs: int) -> int:
    python = str(REPO / ".venv/bin/python")
    files = [path for index, path in enumerate(test_files()) if index % parts == part - 1]
    probe = ["strace", "-f", "--seccomp-bpf", "-qq", "-e", "trace=%file", "-o", os.devnull, "true"]
    seccomp = subprocess.run(probe, capture_output=True).returncode == 0
    out.mkdir(parents=True, exist_ok=True)
    baseline = REPO / BASELINE
    baseline.write_text("def test_nothing():\n    assert True\n")
    try:
        ambient = trace_one(BASELINE, out, python, seccomp)
    finally:
        baseline.unlink()
    if ambient["rc"] != "0":
        print(f"the empty test file did not pass under strace: {ambient}")
        return 1
    print(f"part {part}/{parts}: {len(files)} test files, seccomp-bpf={seccomp}", flush=True)
    with ThreadPoolExecutor(jobs) as pool:
        results = list(pool.map(lambda path: trace_one(path, out, python, seccomp), files))
    report = {
        "part": part,
        "parts": parts,
        "digest": documentation_digest(),
        "commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO, text=True
        ).strip(),
        "ambient": ambient["touched"],
        "results": results,
    }
    (out / f"census-{part}.json").write_text(json.dumps(report))
    return 0


def beyond_ambient(touches: dict[str, int], ambient: dict[str, int]) -> list[str]:
    """What a test file touched more often than the empty test file did."""
    return sorted(key for key, count in touches.items() if count > ambient.get(key, 0))


def combine(folder: Path, target: Path = SKIP_FILE) -> int:
    reports = [json.loads(path.read_text()) for path in sorted(folder.rglob("census-*.json"))]
    problems = []
    if not reports:
        problems.append("no census parts found")
    else:
        first = reports[0]
        have = sorted(report["part"] for report in reports)
        if have != list(range(1, first["parts"] + 1)):
            problems.append(f"parts {have} of {first['parts']}")
        for key in ("digest", "commit", "parts"):
            if any(report[key] != first[key] for report in reports):
                problems.append(f"the parts disagree on {key}")
        if first["digest"] != documentation_digest():
            problems.append("the parts watched another documentation set than this checkout's")
    if problems:
        for problem in problems:
            print(f"docs reads census: {problem}")
        return 1
    proven, readers, unproven = [], {}, {}
    for report in reports:
        for result in report["results"]:
            reads = beyond_ambient(result["touched"], report["ambient"])
            if result["rc"] != "0" or result["state"] != "exited":
                unproven[result["file"]] = f"rc={result['rc']}, {result['state']}"
            elif reads:
                readers[result["file"]] = reads
            else:
                proven.append((result["file"], result["blob"]))
    lines = [
        "# Unit test files that a docs-only pull request leaves out (test/_docs_only.py).",
        "# Each ran alone under strace and passed, and no process it started opened, looked up",
        "# or listed a documentation path. `<git blob hash> <test file>`: a file whose bytes",
        "# changed since is unproven and runs. Written by scripts/docs_reads_census.py from the",
        "# `Docs reads census` workflow; do not add a line by hand. Deleting one is always safe.",
        f"# census: commit {first['commit']}, {len(proven)} of "
        f"{len(proven) + len(readers) + len(unproven)} test files",
        f"{DIGEST_PREFIX}{documentation_digest()}",
        *(f"{blob} {name}" for name, blob in sorted(proven)),
    ]
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {"proven": len(proven), "readers": readers, "unproven": unproven}
    (folder / "census-summary.json").write_text(json.dumps(summary, indent=1))
    print(f"{len(proven)} test files touch no documentation and are left out of a docs-only run")
    print(f"{len(readers)} read documentation; {len(unproven)} did not pass under strace: ")
    for name, why in sorted(unproven.items()):
        print(f"  unproven {name}: {why}")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    tracer = commands.add_parser("trace")
    tracer.add_argument("part", type=int)
    tracer.add_argument("parts", type=int)
    tracer.add_argument("out", type=Path)
    tracer.add_argument("--jobs", type=int, default=4)
    combiner = commands.add_parser("combine")
    combiner.add_argument("folder", type=Path)
    args = parser.parse_args(argv)
    if args.command == "trace":
        return trace(args.part, args.parts, args.out.resolve(), args.jobs)
    return combine(args.folder)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
