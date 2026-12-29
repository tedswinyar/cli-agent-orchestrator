"""The docs-only test selection (``test/_docs_only.py``) and its census.

Three parts: the skip list and its proofs, a real pytest session in a scratch checkout for
the selection and the guard (a plugin that changes what a session collects, or fails it, is
only visible from outside), and the census that writes the list.
"""

import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from test import _docs_only
from test._docs_only import DIGEST_PREFIX, blob_hash, proven_files, read_skip_file
from textwrap import dedent

import pytest
import yaml

from scripts import ci_changed_paths, docs_reads_census
from scripts.ci_changed_paths import documentation_digest

REPO = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# The skip list
# ---------------------------------------------------------------------------


def _write_list(path: Path, repo: Path, names: list[str], digest: str | None = None) -> None:
    lines = ["# a comment", f"{DIGEST_PREFIX}{digest or documentation_digest()}"]
    lines += [f"{blob_hash(repo / name)} {name}" for name in names]
    path.write_text("\n".join(lines) + "\n")


def test_the_blob_hash_is_gits(tmp_path: Path):
    page = tmp_path / "page.txt"
    page.write_text("what git hashes\n")
    expected = subprocess.check_output(["git", "hash-object", str(page)], text=True).strip()
    assert blob_hash(page) == expected


def test_a_listed_file_is_proven_only_while_its_bytes_are_the_same(tmp_path: Path):
    (tmp_path / "test_a.py").write_text("def test_a(): pass\n")
    (tmp_path / "test_b.py").write_text("def test_b(): pass\n")
    listing = tmp_path / "skip.txt"
    _write_list(listing, tmp_path, ["test_a.py", "test_b.py"])
    assert proven_files(listing, tmp_path) == {"test_a.py", "test_b.py"}
    (tmp_path / "test_b.py").write_text("def test_b(): open('README.md')\n")
    assert proven_files(listing, tmp_path) == {"test_a.py"}
    (tmp_path / "test_a.py").unlink()
    assert proven_files(listing, tmp_path) == set()


def test_a_list_made_for_another_documentation_set_proves_nothing(tmp_path: Path):
    (tmp_path / "test_a.py").write_text("def test_a(): pass\n")
    listing = tmp_path / "skip.txt"
    _write_list(listing, tmp_path, ["test_a.py"], digest="0" * 16)
    assert read_skip_file(listing)[1] == {"test_a.py": blob_hash(tmp_path / "test_a.py")}
    assert proven_files(listing, tmp_path) == set()


def test_a_missing_or_headerless_list_proves_nothing(tmp_path: Path):
    assert proven_files(tmp_path / "absent.txt", tmp_path) == set()
    (tmp_path / "test_a.py").write_text("def test_a(): pass\n")
    listing = tmp_path / "skip.txt"
    listing.write_text(f"{blob_hash(tmp_path / 'test_a.py')} test_a.py\n")
    assert proven_files(listing, tmp_path) == set()


def test_the_digest_changes_with_the_watched_set(monkeypatch: pytest.MonkeyPatch):
    before = documentation_digest()
    monkeypatch.setattr(ci_changed_paths, "DOCS_ONLY", (*ci_changed_paths.DOCS_ONLY, "new/*.md"))
    assert documentation_digest() != before
    monkeypatch.undo()
    # An exception narrows what a pull request may change; it does not void the proofs.
    monkeypatch.setattr(ci_changed_paths, "DOCS_ONLY_EXCEPTIONS", ())
    assert documentation_digest() == before


def test_the_committed_list_was_made_for_this_documentation_set():
    """Changing DOCS_ONLY voids the list: every test file would run on a docs-only PR until
    the `Docs reads census` workflow writes a new one. Commit the new list with the change."""
    digest, entries = read_skip_file()
    assert digest == documentation_digest()
    assert entries, "an empty list means a docs-only pull request runs the whole suite"
    assert all(len(blob) == 40 for blob in entries.values())
    # The list never names a file the Unit Tests step does not run.
    assert all(name.startswith(docs_reads_census.ROOTS) for name in entries)


def test_the_files_that_test_the_documentation_are_not_on_the_list():
    """These read the guides and the links; a docs-only run exists to run them."""
    _digest, entries = read_skip_file()
    for name in (
        "test/test_setup_guide_checker.py",
        "test/test_cao_contributing_skill_accuracy.py",
        "test/cli/commands/test_setup.py",
        "test/test_docs_only.py",
    ):
        assert name not in entries, name


# ---------------------------------------------------------------------------
# A real session in a scratch checkout
# ---------------------------------------------------------------------------

READER = """
    from pathlib import Path

    ROOT = Path(__file__).resolve().parents[1]

    def test_reads_a_page():
        assert "guide" in (ROOT / "docs" / "guide.md").read_text()
"""
LISTER = """
    from pathlib import Path

    ROOT = Path(__file__).resolve().parents[1]

    def test_lists_the_pages():
        assert [page.name for page in (ROOT / "docs").glob("*.md")] == ["guide.md"]
"""
COLLECTION_READER = """
    from pathlib import Path

    PAGES = sorted((Path(__file__).resolve().parents[1] / "docs").rglob("*.md"))

    def test_has_pages():
        assert PAGES
"""
PLAIN = """
    def test_plain(tmp_path):
        (tmp_path / "notes.md").write_text("not in the checkout")
        assert (tmp_path / "notes.md").read_text()
"""
LOOKS_ONLY = """
    from pathlib import Path

    def test_only_checks_that_the_page_exists():
        assert (Path(__file__).resolve().parents[1] / "docs" / "guide.md").exists()
"""


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """A scratch checkout with the real plugin and the real documentation list."""
    repo = tmp_path / "checkout"
    for name in ("test", "scripts", "docs"):
        (repo / name).mkdir(parents=True)
    shutil.copy(REPO / "test/_docs_only.py", repo / "test/_docs_only.py")
    shutil.copy(REPO / "scripts/ci_changed_paths.py", repo / "scripts/ci_changed_paths.py")
    (repo / "test/__init__.py").write_text("")
    (repo / "scripts/__init__.py").write_text("")
    (repo / "test/conftest.py").write_text('pytest_plugins = ("test._docs_only",)\n')
    (repo / "docs/guide.md").write_text("# A guide\n")
    return repo


def _add_tests(repo: Path, listed: dict[str, str], unlisted: dict[str, str] | None = None) -> None:
    for name, body in {**listed, **(unlisted or {})}.items():
        (repo / "test" / name).write_text(dedent(body))
    _write_list(repo / "test/docs_only_skip.txt", repo, [f"test/{name}" for name in listed])


def _session(repo: Path, *args: str, **env: str) -> subprocess.CompletedProcess:
    command = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-o", "addopts=", *args]
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(repo),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(repo),
        **env,
    }
    return subprocess.run(
        command, cwd=repo, env=environment, capture_output=True, text=True, check=False
    )


def test_a_docs_only_run_leaves_out_exactly_the_proven_files(checkout: Path):
    _add_tests(checkout, {"test_plain.py": PLAIN}, {"test_reader.py": READER})
    result = _session(checkout, "test", "-v", CAO_DOCS_ONLY="1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "test_reader.py::test_reads_a_page PASSED" in result.stdout
    assert "test_plain" not in result.stdout
    assert "docs-only selection: leaving out 1 test files" in result.stdout


def test_without_the_variable_every_file_runs(checkout: Path):
    _add_tests(checkout, {"test_plain.py": PLAIN}, {"test_reader.py": READER})
    result = _session(checkout, "test", "-v")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "test_plain.py::test_plain PASSED" in result.stdout
    assert "docs-only selection" not in result.stdout


def test_a_file_edited_since_the_census_runs_again(checkout: Path):
    _add_tests(checkout, {"test_plain.py": PLAIN, "test_other.py": PLAIN})
    (checkout / "test/test_plain.py").write_text(dedent(READER))
    result = _session(checkout, "test", "-v", CAO_DOCS_ONLY="1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "test_plain.py::test_reads_a_page PASSED" in result.stdout
    assert "test_other" not in result.stdout


def test_a_new_test_file_runs(checkout: Path):
    _add_tests(checkout, {"test_plain.py": PLAIN}, {"test_new.py": PLAIN})
    result = _session(checkout, "test", "-v", CAO_DOCS_ONLY="1")
    assert "test_new.py::test_plain PASSED" in result.stdout
    assert "test_plain.py" not in result.stdout


def test_a_list_for_another_documentation_set_leaves_nothing_out(checkout: Path):
    _add_tests(checkout, {"test_plain.py": PLAIN})
    listing = checkout / "test/docs_only_skip.txt"
    listing.write_text(listing.read_text().replace(documentation_digest(), "f" * 16))
    result = _session(checkout, "test", "-v", CAO_DOCS_ONLY="1")
    assert "test_plain.py::test_plain PASSED" in result.stdout
    assert "leaving out 0 test files" in result.stdout


def test_a_docs_only_run_with_a_failing_documentation_test_fails(checkout: Path):
    _add_tests(checkout, {"test_plain.py": PLAIN}, {"test_reader.py": READER})
    (checkout / "docs/guide.md").write_text("# Renamed\n")
    result = _session(checkout, "test", CAO_DOCS_ONLY="1")
    assert result.returncode == 1
    assert "test_reads_a_page" in result.stdout


@pytest.mark.parametrize("workers", [(), ("-n", "2")], ids=["serial", "xdist"])
@pytest.mark.parametrize(
    ("body", "how"),
    [(READER, "docs/guide.md: open by"), (LISTER, "docs: list by"), (COLLECTION_READER, "docs: ")],
    ids=["opens", "lists", "at-collection"],
)
def test_the_guard_fails_a_listed_file_that_reads_documentation(
    checkout: Path, workers: tuple[str, ...], body: str, how: str
):
    _add_tests(checkout, {"test_listed.py": body, "test_plain.py": PLAIN})
    result = _session(checkout, "test", *workers, CAO_DOCS_READS="1")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "docs-only guard: VIOLATION test/test_listed.py reads documentation" in result.stdout
    assert how in result.stdout
    assert "test_plain.py reads" not in result.stdout


@pytest.mark.parametrize("workers", [(), ("-n", "2")], ids=["serial", "xdist"])
def test_the_guard_passes_when_only_unlisted_files_read_documentation(
    checkout: Path, workers: tuple[str, ...]
):
    _add_tests(checkout, {"test_plain.py": PLAIN}, {"test_reader.py": READER})
    result = _session(checkout, "test", *workers, CAO_DOCS_READS="1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "docs-only guard: 1 test files read documentation; none of them is among the 1" in (
        result.stdout
    )


def test_the_guard_is_off_without_its_variable(checkout: Path):
    _add_tests(checkout, {"test_listed.py": READER})
    result = _session(checkout, "test")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "docs-only guard" not in result.stdout


def test_the_guard_does_not_see_a_lookup_without_an_open(checkout: Path):
    """A stated limit, pinned so it is not mistaken for coverage: only the census sees this."""
    _add_tests(checkout, {"test_listed.py": LOOKS_ONLY})
    result = _session(checkout, "test", CAO_DOCS_READS="1")
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_plugin_is_registered_for_the_suite():
    conftest = (REPO / "test/conftest.py").read_text()
    assert '"test._docs_only",' in conftest


# ---------------------------------------------------------------------------
# The census
# ---------------------------------------------------------------------------


def _trace(tmp_path: Path, repo: Path, lines: str) -> Counter:
    log = tmp_path / "strace.log"
    log.write_text(dedent(lines).replace("REPO", str(repo)))
    return docs_reads_census.touched(log, repo)


def test_the_census_counts_opens_lookups_and_listings_of_documentation(tmp_path: Path):
    found = _trace(
        tmp_path,
        tmp_path,
        """\
        101 openat(AT_FDCWD, "README.md", O_RDONLY|O_CLOEXEC) = 3<REPO/README.md>
        101 openat(AT_FDCWD, "REPO/README.md", O_RDONLY|O_CLOEXEC) = 3<REPO/README.md>
        101 newfstatat(AT_FDCWD, "REPO/docs/a/page.md", {st_mode=S_IFREG|0644}, 0) = 0
        101 newfstatat(AT_FDCWD, "REPO/docs/absent.md", 0x7ff, 0) = -1 ENOENT (No such file)
        101 openat(AT_FDCWD, "REPO/docs/absent.md", O_RDONLY) = -1 ENOENT (No such file)
        101 openat(AT_FDCWD, "REPO/docs/a", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 4
        101 openat(AT_FDCWD, "REPO", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 4
        101 openat(AT_FDCWD, "REPO/src", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 4
        101 openat(AT_FDCWD, "REPO/src/pkg/agent_store/developer.md", O_RDONLY) = 5
        101 openat(AT_FDCWD, "REPO/docs/tool.py", O_RDONLY) = 5
        101 openat(AT_FDCWD, "/etc/README.md", O_RDONLY) = 5
        101 openat(6<REPO/changelog.d>, "1.Fixed.md", O_RDONLY) = 7
        """,
    )
    assert found == {
        "open README.md": 2,
        "look docs/a/page.md": 1,
        "look docs/absent.md": 2,
        "list docs/a": 1,
        "open changelog.d/1.Fixed.md": 1,
    }


def test_the_census_follows_each_process_working_directory(tmp_path: Path):
    found = _trace(
        tmp_path,
        tmp_path,
        """\
        100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD) = 101
        101 chdir("REPO/examples") = 0
        101 clone3({flags=CLONE_VM}, 88 <unfinished ...>
        102 openat(AT_FDCWD, "changelog.d/9.Fixed.md", O_RDONLY) = 3
        101 <... clone3 resumed>) = 102
        102 execve("/usr/bin/git", ["git", "status"], 0x1 /* 3 vars */) = 0
        102 openat(AT_FDCWD, "deploy/README.md", O_RDONLY <unfinished ...>
        100 openat(AT_FDCWD, "CONTRIBUTING.md", O_RDONLY) = 3
        102 <... openat resumed>) = 3
        101 fchdir(5<REPO/docs>) = 0
        101 newfstatat(AT_FDCWD, "page.md", {st_mode=S_IFREG|0644}, 0) = 0
        """,
    )
    assert found == {
        # 102 is first seen before its parent's clone returns: it starts in the checkout.
        "open changelog.d/9.Fixed.md": 1,
        "open examples/deploy/README.md": 1,
        "open CONTRIBUTING.md": 1,
        "look docs/page.md": 1,
    }


def test_only_touches_beyond_the_empty_test_file_count():
    ambient = {"look README.md": 1, "look CONTRIBUTING.md": 1}
    assert docs_reads_census.beyond_ambient({"look README.md": 1}, ambient) == []
    assert docs_reads_census.beyond_ambient(
        {"look README.md": 2, "open README.md": 1, "list docs": 1}, ambient
    ) == ["list docs", "look README.md", "open README.md"]


def _part(part: int, results: list[dict], **changes: object) -> dict:
    report = {
        "part": part,
        "parts": 2,
        "digest": documentation_digest(),
        "commit": "c" * 40,
        "ambient": {"look README.md": 1},
        "results": results,
    }
    return report | changes


def _result(name: str, touched: dict[str, int] | None = None, **changes: object) -> dict:
    result = {
        "file": name,
        "blob": "b" * 40,
        "rc": "0",
        "state": "exited",
        "touched": touched or {"look README.md": 1},
    }
    return result | changes


def test_combine_lists_only_files_that_passed_and_touched_nothing(tmp_path: Path):
    parts = [
        _part(
            1, [_result("test/test_plain.py"), _result("test/test_reads.py", {"open README.md": 1})]
        ),
        _part(
            2,
            [
                _result("test/test_failed.py", rc="1"),
                _result("test/test_left_a_daemon.py", state="left processes behind"),
                _result("test/test_lists.py", {"list docs": 1}),
                _result("test/test_also_plain.py", {}),
            ],
        ),
    ]
    for report in parts:
        (tmp_path / f"census-{report['part']}.json").write_text(json.dumps(report))
    target = tmp_path / "skip.txt"
    assert docs_reads_census.combine(tmp_path, target) == 0
    digest, entries = read_skip_file(target)
    assert digest == documentation_digest()
    assert entries == {"test/test_plain.py": "b" * 40, "test/test_also_plain.py": "b" * 40}
    summary = json.loads((tmp_path / "census-summary.json").read_text())
    assert set(summary["readers"]) == {"test/test_reads.py", "test/test_lists.py"}
    assert set(summary["unproven"]) == {"test/test_failed.py", "test/test_left_a_daemon.py"}


@pytest.mark.parametrize(
    "parts",
    [
        [],
        [_part(1, [_result("test/test_plain.py")])],
        [_part(1, []), _part(2, [], commit="d" * 40)],
        [_part(1, [], digest="0" * 16), _part(2, [], digest="0" * 16)],
        [_part(1, []), _part(1, [])],
    ],
    ids=["none", "one-missing", "two-commits", "another-set", "same-part-twice"],
)
def test_combine_refuses_parts_that_are_not_one_whole_census(tmp_path: Path, parts: list[dict]):
    for index, report in enumerate(parts):
        (tmp_path / f"census-{index}-{report['part']}.json").write_text(json.dumps(report))
    target = tmp_path / "skip.txt"
    assert docs_reads_census.combine(tmp_path, target) == 1
    assert not target.exists()


def test_the_census_traces_the_test_files_of_the_unit_tests_step():
    """The census and the Unit Tests step must agree on what the suite is."""
    workflow = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text())
    steps = workflow["jobs"]["test"]["steps"]
    run = next(step["run"] for step in steps if step.get("name") == "Run unit tests with coverage")
    command = run[run.index("uv run pytest ") :].replace("\\\n", " ").split()
    paths = tuple(word.rstrip("/") for word in command[3:] if not word.startswith("-"))
    assert paths[: len(docs_reads_census.ROOTS)] == docs_reads_census.ROOTS
    ignored = {word.split("=", 1)[1] for word in command if word.startswith("--ignore=")}
    assert {name.rstrip("/") for name in docs_reads_census.IGNORED} == ignored
    files = docs_reads_census.test_files()
    assert "test/test_ci_changed_paths.py" in files
    assert not [name for name in files if name.startswith("test/e2e/")]


def test_the_census_workflow_is_dispatched_by_hand_and_runs_every_part():
    workflow = yaml.safe_load((REPO / ".github/workflows/docs-reads-census.yml").read_text())
    assert set(workflow.get("on", workflow.get(True))) == {"workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "read"}
    trace = workflow["jobs"]["trace"]
    parts = trace["strategy"]["matrix"]["part"]
    assert parts == list(range(1, len(parts) + 1))
    runs = [step.get("run", "") for step in trace["steps"]]
    run = next(run for run in runs if "docs_reads_census.py trace" in run)
    assert f'trace "$PART" {len(parts)} ' in run
    assert workflow["jobs"]["combine"]["needs"] == "trace"


def test_the_module_docstring_names_what_the_guard_cannot_see():
    text = _docs_only.__doc__ or ""
    for limit in ("cache", "Path.exists()", "child process", "git objects"):
        assert limit in text
