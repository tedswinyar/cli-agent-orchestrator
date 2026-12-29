"""The unit tests a docs-only pull request may leave out, and the guard on that list.

A pull request that changes only documentation (``is_documentation`` in
``scripts/ci_changed_paths.py``) runs Unit Tests with ``CAO_DOCS_ONLY=1``. This plugin then
leaves out every test file that ``test/docs_only_skip.txt`` proves does not touch
documentation. Everything else runs: a new test file, a test file edited since the proof was
made, and every test file that reads documentation.

The proof is a census (``scripts/docs_reads_census.py``): each test file runs alone under
``strace``, and a file goes on the list only if it passed and no process it started opened,
looked up or listed a documentation path. The list pins each file's git blob hash, so an
edited test file is unproven until the next census. The list also names the watched set
(``documentation_digest``); a list made for another set proves nothing and is ignored.

The guard covers what the hashes cannot: an unchanged test file that starts to read
documentation because code it calls changed. With ``CAO_DOCS_READS=1`` (the full Unit Tests
run on Python 3.12) a ``sys.addaudithook`` hook notes each ``open`` of a documentation path
and each ``os.listdir`` / ``os.scandir`` of a documentation folder (``glob``, ``rglob``,
``iterdir`` and ``os.walk`` all go through these) made from code in this checkout while a
test file runs or is collected. A listed file that reads documentation fails the session.

What the guard cannot see, and only the next census catches:

- a read through a cache an earlier test filled (``lru_cache``, a module constant, a session
  fixture): only the first reader opens the file;
- ``Path.exists()`` / ``os.stat`` with no open;
- a child process (``git``, ``node``, a wheel build, another Python);
- a read on a thread that was already running when the test started.

Neither sees documentation read out of git objects (``git show``, ``git ls-files``).
"""

import hashlib
import os
import sys
import threading
from pathlib import Path
from typing import Any, Iterator

import pytest

from scripts.ci_changed_paths import (
    documentation_digest,
    holds_documentation,
    may_be_documentation,
)

ONLY_ENV = "CAO_DOCS_ONLY"
GUARD_ENV = "CAO_DOCS_READS"
SKIP_FILE = Path(__file__).with_name("docs_only_skip.txt")
DIGEST_PREFIX = "# documentation: "
REPO = os.path.realpath(str(Path(__file__).resolve().parents[1]))
_PREFIX = REPO + os.sep
_WORKER_KEY = "cao_docs_reads"


def blob_hash(path: Path) -> str:
    """The git blob id of the file's bytes, as ``git hash-object`` prints it."""
    data = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def read_skip_file(path: Path = SKIP_FILE) -> tuple[str, dict[str, str]]:
    """The watched set the list was made for, and its entries (test file -> blob hash)."""
    digest = ""
    entries = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith(DIGEST_PREFIX):
                digest = line[len(DIGEST_PREFIX) :].strip()
            elif line and not line.startswith("#"):
                blob, _, name = line.partition(" ")
                entries[name.strip()] = blob
    return digest, entries


def proven_files(path: Path = SKIP_FILE, repo: Path = Path(REPO)) -> set[str]:
    """The listed test files whose proof still holds: same watched set, same bytes."""
    digest, entries = read_skip_file(path)
    if digest != documentation_digest():
        return set()
    return {
        name
        for name, blob in entries.items()
        if (repo / name).is_file() and blob_hash(repo / name) == blob
    }


def relative(path: Any) -> str | None:
    """``path`` relative to the checkout, or None when it is outside it or not a path."""
    if isinstance(path, int) or path is None:
        return None
    if isinstance(path, bytes):
        path = os.fsdecode(path)
    elif not isinstance(path, str):
        path = os.fspath(path)
        if isinstance(path, bytes):
            path = os.fsdecode(path)
    if not path.startswith(os.sep):
        path = os.path.join(os.getcwd(), path)
    if REPO not in path:
        return None
    path = os.path.normpath(path)
    if path == REPO or not path.startswith(_PREFIX):
        return None
    return path[len(_PREFIX) :].replace(os.sep, "/")


def _reader(listing: bool) -> str:
    """The nearest caller in this checkout, or "" when there is none.

    A listing made by the import system (a ``sys.path`` entry being searched) has none: it
    says nothing about what the test reads.
    """
    frame = sys._getframe(2)
    while frame is not None:
        filename = frame.f_code.co_filename
        if listing and ("importlib" in filename or filename.endswith("pkgutil.py")):
            return ""
        if filename.startswith(_PREFIX) and filename != __file__:
            rel = filename[len(_PREFIX) :]
            if not rel.startswith(".venv"):
                return f"{rel}:{frame.f_code.co_name}"
        frame = frame.f_back
    return ""


class DocsOnlySelection:
    """``CAO_DOCS_ONLY=1``: leave out the test files proven not to touch documentation."""

    def __init__(self) -> None:
        _digest, entries = read_skip_file()
        self.listed = len(entries)
        self.skip = proven_files()

    def pytest_ignore_collect(self, collection_path: Path) -> bool | None:
        # pytest does not ask for a file named on the command line: that one always runs.
        rel = relative(collection_path)
        return True if rel in self.skip else None

    def pytest_report_header(self) -> str:
        return (
            f"docs-only selection: leaving out {len(self.skip)} test files proven not to touch "
            f"documentation ({self.listed} listed in {SKIP_FILE.name}; a file that changed "
            "since the census runs)"
        )


class DocsReadsGuard:
    """``CAO_DOCS_READS=1``: fail when a test file on the skip list reads documentation."""

    def __init__(self) -> None:
        self.skip = proven_files()
        self.file = ""  # the test file that runs or is collected now
        self.lingering: set[int] = set()
        self.reads: dict[tuple[str, str], str] = {}
        self.active = True
        self.workers_down = 0
        self.workers_reported = 0
        sys.addaudithook(self._audit)

    # -- the audit hook ---------------------------------------------------------
    def _audit(self, event: str, args: tuple[Any, ...]) -> None:
        if event != "open" and event != "os.listdir" and event != "os.scandir":
            return
        if not self.active or not self.file:
            return
        try:
            rel = relative(args[0] if args[0] is not None else ".")
            if rel is None:
                return
            if event == "open":
                if not may_be_documentation(rel):
                    return
            elif not holds_documentation(rel):
                return
            key = (self.file, rel)
            if key in self.reads or threading.get_ident() in self.lingering:
                return
            reader = _reader(event != "open")
            if reader:
                self.reads[key] = f"{'open' if event == 'open' else 'list'} by {reader}"
        except Exception:  # noqa: BLE001 -- an audit hook that raises breaks the caller
            return

    def _enter(self, nodeid: str) -> tuple[str, set[int]]:
        before = (self.file, self.lingering)
        self.file = nodeid.split("::", 1)[0]
        main = threading.main_thread().ident
        self.lingering = {thread.ident for thread in threading.enumerate() if thread.ident} - {
            main,
            threading.get_ident(),
        }
        return before

    # -- which test file is running ---------------------------------------------
    @pytest.hookimpl(hookwrapper=True)
    def pytest_make_collect_report(self, collector: pytest.Collector) -> Iterator[None]:
        before = self._enter(collector.nodeid)
        try:
            yield
        finally:
            self.file, self.lingering = before

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_protocol(self, item: pytest.Item) -> Iterator[None]:
        before = self._enter(item.nodeid)
        try:
            yield
        finally:
            self.file, self.lingering = before

    # -- the verdict --------------------------------------------------------------
    @pytest.hookimpl(optionalhook=True)  # an xdist hook; -p no:xdist must still load
    def pytest_testnodedown(self, node: Any, error: Any) -> None:
        del error
        self.workers_down += 1
        reads = getattr(node, "workeroutput", {}).get(_WORKER_KEY)
        if reads is not None:
            self.workers_reported += 1
            for name, rel, how in reads:
                self.reads.setdefault((name, rel), how)

    def violations(self) -> list[str]:
        """One line per listed test file that read documentation, with its first read."""
        first: dict[str, tuple[str, str]] = {}
        count: dict[str, int] = {}
        for (name, rel), how in sorted(self.reads.items()):
            if name in self.skip:
                first.setdefault(name, (rel, how))
                count[name] = count.get(name, 0) + 1
        lines = [
            f"{name} reads documentation ({rel}: {how}; {count[name]} path(s) in all), but "
            f"{SKIP_FILE.name} lists it as not touching any. Delete its line there; the next "
            "census decides again."
            for name, (rel, how) in first.items()
        ]
        if self.workers_reported != self.workers_down:
            lines.append(
                f"only {self.workers_reported} of {self.workers_down} pytest-xdist worker(s) "
                "reported their documentation reads, so the others were not checked"
            )
        return lines

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session) -> None:
        self.active = False
        workeroutput = getattr(session.config, "workeroutput", None)
        if workeroutput is not None:
            workeroutput[_WORKER_KEY] = [
                [name, rel, how] for (name, rel), how in self.reads.items()
            ]
        elif self.violations():
            session.exitstatus = pytest.ExitCode.TESTS_FAILED

    def pytest_terminal_summary(self, terminalreporter: Any) -> None:
        problems = self.violations()
        for line in problems:
            terminalreporter.write_line(f"docs-only guard: VIOLATION {line}")
        if not problems:
            readers = {name for name, _rel in self.reads}
            terminalreporter.write_line(
                f"docs-only guard: {len(readers)} test files read documentation; none of them "
                f"is among the {len(self.skip)} that a docs-only run leaves out"
            )


def pytest_configure(config: pytest.Config) -> None:
    if os.environ.get(ONLY_ENV) and not config.pluginmanager.has_plugin("cao-docs-only"):
        config.pluginmanager.register(DocsOnlySelection(), "cao-docs-only")
    if os.environ.get(GUARD_ENV) and not config.pluginmanager.has_plugin("cao-docs-reads"):
        config.pluginmanager.register(DocsReadsGuard(), "cao-docs-reads")
