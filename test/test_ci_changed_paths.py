"""Keep the path-aware gate's change range and filters trustworthy."""

import json
import re
import subprocess
from pathlib import Path
from typing import Callable

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from scripts import ci_changed_paths
from scripts.ci_changed_paths import (
    DOCS_ONLY,
    DOCS_ONLY_EXCEPTIONS,
    DOCS_ONLY_TOP_LEVEL,
    EXCLUDE_EXCEPTIONS,
    EXCLUDE_FILTERS,
    FILTERS,
    changed_revisions,
    docs_only,
    holds_documentation,
    is_documentation,
    matching_filters,
    may_be_documentation,
)

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
PROVIDER_PATHS = {
    "antigravity": {
        "src/cli_agent_orchestrator/providers/antigravity_cli.py",
        "test/providers/test_antigravity_cli_*.py",
        "test/providers/fixtures/agy_*.txt",
        "pyproject.toml",
    },
    "claude": {
        "src/cli_agent_orchestrator/providers/claude_code.py",
        "test/providers/test_claude_code_*.py",
        "test/providers/test_busy_pattern_settled_output_guard.py",
        "pyproject.toml",
    },
    "codex": {
        "src/cli_agent_orchestrator/providers/codex.py",
        "test/providers/test_codex_*.py",
        "test/providers/fixtures/codex_*.txt",
        "pyproject.toml",
    },
    "kiro": {
        "src/cli_agent_orchestrator/providers/kiro_cli.py",
        "test/providers/test_kiro_cli_*.py",
        "test/providers/fixtures/kiro_cli_*.txt",
        "pyproject.toml",
    },
}
PROVIDER_WORKFLOWS = {
    "antigravity": "test-antigravity-cli-provider.yml",
    "claude": "test-claude-code-provider.yml",
    "codex": "test-codex-provider.yml",
    "kiro": "test-kiro-cli-provider.yml",
}


@pytest.mark.parametrize(("name", "paths"), PROVIDER_PATHS.items())
def test_provider_filters_cover_source_paths_without_dead_workflows(name: str, paths: set[str]):
    assert set(FILTERS[name]) == paths | {
        ".github/workflows/ci.yml",
        "scripts/ci_changed_paths.py",
    }
    assert not (WORKFLOWS / PROVIDER_WORKFLOWS[name]).exists()


def test_filters_do_not_reference_deleted_robotics_workflows():
    assert all(
        not pattern.endswith(("robotics-transport.yml", "robotics-factory.yml"))
        for patterns in FILTERS.values()
        for pattern in patterns
    )


def test_filters_do_not_use_double_star_slash():
    assert all(
        "**/" not in pattern for patterns in FILTERS.values() for pattern in patterns
    ), "GitHub paths treats **/ as zero or more folders, but Python fnmatch does not"


@pytest.mark.parametrize("name", ("transport", "factory"))
def test_robotics_filters_cover_example_and_shared_sources(name: str):
    example = "cross-zone-transport" if name == "transport" else "hierarchical-factory"
    assert {
        f"examples/showcases/robotics/{example}/**",
        "src/cli_agent_orchestrator/models/provider.py",
        "src/cli_agent_orchestrator/schemas/agent_profile.schema.json",
        "src/cli_agent_orchestrator/utils/enforcement.py",
    } <= set(FILTERS[name])


def test_changes_to_detector_or_ci_trigger_every_filtered_job():
    assert all(matching_filters(["scripts/ci_changed_paths.py"]).values())
    assert all(matching_filters([".github/workflows/ci.yml"]).values())


def test_keyless_e2e_is_unfiltered_even_for_unrelated_changes():
    workflow = yaml.safe_load((WORKFLOWS / "ci.yml").read_text())
    job = workflow["jobs"]["e2e-mock"]
    assert "if" not in job and "needs" not in job
    assert "e2e-mock" not in workflow["jobs"]["filtered-gate"]["needs"]


def test_changed_paths_detector_requires_workflow_code_owner_review():
    entries = [
        line.split("#", 1)[0].split()
        for line in (WORKFLOWS.parent / "CODEOWNERS").read_text().splitlines()
    ]
    assert ["/.github/workflows/", "@awslabs/multiq"] in entries
    assert ["/scripts/ci_changed_paths.py", "@awslabs/multiq"] in entries


def test_docs_pr_build_does_not_share_production_deploy_concurrency_group():
    doc = yaml.safe_load((WORKFLOWS / "gh-pages.yml").read_text())
    assert doc["concurrency"]["group"] == (
        "${{ github.event_name == 'pull_request' && format('docs-pr-{0}', github.ref) || 'pages' }}"
    )
    assert doc["concurrency"]["cancel-in-progress"] is False


def test_pr_uses_checkout_merge_commit(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GITHUB_SHA", "merge")
    assert changed_revisions("pull_request", {"pull_request": {"base": {"sha": "base"}}}) == (
        "base",
        "merge",
    )


def test_filter_matches_nested_docs_and_does_not_match_unrelated():
    assert matching_filters(["docusaurus/src/index.ts"])["docs"]
    assert not any(matching_filters(["README.md"]).values())


@pytest.mark.parametrize(
    "path",
    [
        "apps/cao-shelf/shelf-core/cao_shelf/poller.py",
        "apps/cao-shelf/shelf-core/schemas/shelf.schema.json",
        "apps/cao-shelf/kiro-crew/backend/server.py",
        "apps/cao-shelf/kiro-crew/ui/src/components/AnswerBox.tsx",
        "apps/cao-shelf/kiro-crew/ui/vitest.config.ts",
        "apps/cao-shelf/kiro-crew/install.sh",
        "apps/cao-shelf/hermes/dashboard/plugin_api.py",
        "apps/cao-shelf/hermes/desktop/plugin.js",
        # the example the job runs the rig of
        "examples/ui/apps/cao-shelf/kiro-crew/e2e/rig/fake_cao.py",
        "examples/ui/apps/cao-shelf/kiro-crew/e2e/pytest.ini",
        # read by the job from outside the app folders
        "src/cli_agent_orchestrator/ops_mcp_server/server.py",
        "src/cli_agent_orchestrator/plugins/registry.py",
        # the shipped-set recorder the page's vite.config.ts imports (and its tsc interface)
        "scripts/shipped-packages.mjs",
        "scripts/shipped-packages.d.mts",
        # the dependency gate code whose check of the page's build record the job runs
        "scripts/dependency_security.py",
        ".github/dependency-security/policy.json",
        "test/test_dependency_security_review.py",
        "test/test_dependency_security_shipped.py",
        "pyproject.toml",
        "uv.lock",
        "mypy.ini",
    ],
)
def test_cao_shelf_changes_select_the_cao_shelf_apps_job(path: str):
    assert matching_filters([path])["cao_shelf"]


@pytest.mark.parametrize(
    "path",
    [
        "examples/ui/ag-ui/README.md",
        "examples/ui/apps/README.md",
        "src/cli_agent_orchestrator/api/main.py",
        "README.md",
    ],
)
def test_unrelated_changes_do_not_select_the_cao_shelf_apps_job(path: str):
    assert not matching_filters([path])["cao_shelf"]


@pytest.mark.parametrize(
    "path",
    [
        "apps/cao-shelf/hermes/desktop/plugin.js",
        "apps/cao-shelf/hermes/tests/page/page.test.mjs",
        "apps/cao-shelf/hermes/tests/page/package-lock.json",
        "apps/cao-shelf/hermes/ui/vitest.config.ts",
        "apps/cao-shelf/hermes/ui/src/App.tsx",
        # the shared UI modules: vite.config.ts aliases shelf-core-ui to this tree
        "apps/cao-shelf/shelf-core/ui/logic/shelf.ts",
        # vite.config.ts imports the shipped-set recorder; tsc reads its interface
        "scripts/shipped-packages.mjs",
        "scripts/shipped-packages.d.mts",
        # the drift check runs the Kiro Crew hasher with this page's stamp file
        "apps/cao-shelf/kiro-crew/ui/scripts/inputs_hash.py",
    ],
)
def test_hermes_page_changes_select_the_hermes_shelf_job(path: str):
    assert matching_filters([path])["hermes_shelf"]


@pytest.mark.parametrize(
    "path",
    [
        # the Python half is the cao-shelf-apps job's, not the page job's
        "apps/cao-shelf/hermes/dashboard/plugin_api.py",
        "apps/cao-shelf/kiro-crew/ui/src/App.tsx",
        # the old location is gone; a change there must not select the page job
        "examples/ui/apps/cao-shelf/hermes/desktop/plugin.js",
        "README.md",
        # shelf-core Python is the cao-shelf-apps job's, not the page job's
        "apps/cao-shelf/shelf-core/cao_shelf/actions.py",
    ],
)
def test_other_changes_do_not_select_the_hermes_shelf_job(path: str):
    assert not matching_filters([path])["hermes_shelf"]


@pytest.mark.parametrize(
    "path",
    [
        "examples/deploy/ec2/cdk/cao_box_stack.py",
        "examples/deploy/ec2/cdk/requirements.txt",
        "examples/deploy/ec2/cdk/snapshot/CaoBox.template.json",
        "examples/deploy/ec2/tests/test_cdk.py",
        "examples/deploy/ec2/README.md",
        # the gate the job runs under
        "test/_must_run.py",
    ],
)
def test_remote_ec2_sample_changes_select_the_cdk_job(path: str):
    assert matching_filters([path])["remote_ec2_cdk"]


@pytest.mark.parametrize(
    "path",
    [
        "examples/deploy/README.md",
        "examples/deploy/ec2-other/app.py",
        "docs/remote.md",
        "src/cli_agent_orchestrator/cli/commands/remote.py",
        "README.md",
    ],
)
def test_other_changes_do_not_select_the_cdk_job(path: str):
    assert not matching_filters([path])["remote_ec2_cdk"]


@pytest.mark.parametrize(
    ("event_name", "payload"),
    [
        ("push", {"before": "base", "after": "head", "commits": [{"modified": ["README.md"]}]}),
        ("push", {"before": "0" * 40, "after": "head"}),
        ("merge_group", {"merge_group": {"base_sha": "base", "head_sha": "head"}}),
        ("merge_group", {"merge_group": {"head_sha": "head"}}),
    ],
)
def test_non_pr_events_select_all_without_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event_name: str, payload: dict
):
    event = tmp_path / "event.json"
    event.write_text(json.dumps(payload))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", event_name)

    def unexpected_diff(*args: object, **kwargs: object) -> bytes:
        pytest.fail("push and merge_group must not diff paths")

    monkeypatch.setattr(ci_changed_paths.subprocess, "check_output", unexpected_diff)
    ci_changed_paths.main()
    assert output.read_text().splitlines() == [
        *(f"{name}=true" for name in (*FILTERS, *EXCLUDE_FILTERS)),
        f"unit_matrix={json.dumps(ci_changed_paths.unit_matrix(True))}",
        # Never docs-only: main, release branches and the merge queue run the full suite.
        "docs_only=false",
    ]


def test_pull_request_zero_base_refuses_to_write_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # The zero-SHA range guard is reachable only for pull_request events.
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": "0" * 40}}}))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", "head")
    with pytest.raises(ValueError, match="no valid change range"):
        ci_changed_paths.main()
    assert not output.exists()


@pytest.mark.parametrize(
    ("event_name", "payload", "head"),
    [
        ("pull_request", {"pull_request": {"base": {"sha": ""}}}, "head"),
        ("pull_request", {"pull_request": {"base": {"sha": "base"}}}, ""),
        ("pull_request", {"pull_request": {"base": {}}}, "head"),
        ("workflow_dispatch", {}, "head"),
        ("unknown", {}, "head"),
    ],
)
def test_invalid_ranges_and_events_never_emit_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event_name: str, payload: dict, head: str
):
    event = tmp_path / "event.json"
    event.write_text(json.dumps(payload))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", event_name)
    monkeypatch.setenv("GITHUB_SHA", head)
    with pytest.raises((ValueError, KeyError)):
        ci_changed_paths.main()
    assert not output.exists()


def test_deleted_file_selects_provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": "base"}}}))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", "head")
    monkeypatch.setattr(
        ci_changed_paths.subprocess,
        "check_output",
        lambda *args, **kwargs: b"src/cli_agent_orchestrator/providers/kiro_cli.py\0",
    )
    ci_changed_paths.main()
    assert "kiro=true\n" in output.read_text()
    assert "docs=false\n" in output.read_text()


def _required_workflow_files() -> set[str]:
    skill = WORKFLOWS.parents[1] / "skills/cao-contributing/references/pr-gating-workflows.md"
    rows = dict(
        re.findall(
            r"^\| \*\*(Secret Scan|cargo-deny|Actions Security)\*\* \(`([^`]+)`\)",
            skill.read_text(),
            re.MULTILINE,
        )
    )
    assert set(rows) == {"Secret Scan", "cargo-deny", "Actions Security"}
    return {"ci.yml", *rows.values()}


@pytest.mark.parametrize("filename", sorted(_required_workflow_files()))
def test_required_workflows_run_for_merge_groups(filename: str):
    spec = yaml.safe_load((WORKFLOWS / filename).read_text())
    triggers = spec.get("on", spec.get(True))
    assert "merge_group" in triggers


def test_secret_scan_covers_the_merge_group_commit_range():
    scan = (WORKFLOWS / "secret-scan.yml").read_text()
    assert "github.event.merge_group.base_sha" in scan
    assert "github.event.merge_group.head_sha" in scan
    assert "github.event_name == 'merge_group'" in scan


def test_pull_request_emits_path_results(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": "base"}}}))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", "head")

    def changed_files(command: list[str], **kwargs: object) -> bytes:
        assert command == ["git", "diff", "--name-only", "--no-renames", "-z", "base", "head"]
        return b"docusaurus/src/index.ts\0"

    monkeypatch.setattr(ci_changed_paths.subprocess, "check_output", changed_files)
    ci_changed_paths.main()
    assert "docs=true\n" in output.read_text()
    assert "kiro=false\n" in output.read_text()


def test_unreadable_range_does_not_emit_skip_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": "base"}}}))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", "head")

    def unreadable_range(command: list[str], **kwargs: object) -> bytes:
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(ci_changed_paths.subprocess, "check_output", unreadable_range)
    with pytest.raises(subprocess.CalledProcessError):
        ci_changed_paths.main()
    assert not output.exists()


def test_renamed_away_provider_file_still_selects_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    original = tmp_path / "src/cli_agent_orchestrator/providers/codex.py"
    original.parent.mkdir(parents=True)
    original.write_text("original provider contents\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    commit = [
        "git",
        "-c",
        "user.name=CI Test",
        "-c",
        "user.email=ci@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--quiet",
        "-m",
        "test",
    ]
    subprocess.run(commit, cwd=tmp_path, check=True)
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path).decode().strip()
    subprocess.run(
        [
            "git",
            "mv",
            str(original.relative_to(tmp_path)),
            str(original.with_name("codex_old.py").relative_to(tmp_path)),
        ],
        cwd=tmp_path,
        check=True,
    )
    subprocess.run(commit, cwd=tmp_path, check=True)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path).decode().strip()
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": base}}}))
    output = tmp_path / "output"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", head)
    ci_changed_paths.main()
    assert "codex=true\n" in output.read_text()


def _git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid"]
    command = ["git", *identity, "-c", "commit.gpgsign=false", *args]
    return subprocess.check_output(command, cwd=repo, text=True).strip()


def _commit_file(repo: Path, relpath: str, text: str) -> str:
    path = repo / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    _git(repo, "add", relpath)
    _git(repo, "commit", "--quiet", "-m", relpath)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def stale_base_pr(tmp_path: Path) -> dict[str, str]:
    """GitHub's shape for #1794: a docs PR whose base.sha is behind the base its merge
    commit was built on, while main gained a Python change in between."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "--quiet", "-b", "main")
    stale = _commit_file(repo, "README.md", "start\n")
    _git(repo, "checkout", "--quiet", "-b", "docs-pr")
    pr_head = _commit_file(repo, "docs/setup/guide.md", "guide\n")
    _git(repo, "checkout", "--quiet", "main")
    main = _commit_file(repo, "src/cli_agent_orchestrator/providers/codex.py", "x = 1\n")
    _git(repo, "merge", "--quiet", "--no-ff", "-m", "merge", pr_head)
    merge = _git(repo, "rev-parse", "HEAD")
    return {"repo": str(repo), "stale": stale, "pr_head": pr_head, "main": main, "merge": merge}


def _run_main(monkeypatch: pytest.MonkeyPatch, case: dict[str, str], event: dict) -> str:
    repo = Path(case["repo"])
    event_path = repo.parent / "event.json"
    event_path.write_text(json.dumps(event))
    output = repo.parent / "output"
    monkeypatch.chdir(repo)
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", case["merge"])
    ci_changed_paths.main()
    return output.read_text()


def test_a_pr_behind_main_is_judged_by_its_own_change(
    stale_base_pr: dict[str, str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
):
    event = {
        "pull_request": {
            "base": {"sha": stale_base_pr["stale"]},
            "head": {"sha": stale_base_pr["pr_head"]},
        }
    }
    output = _run_main(monkeypatch, stale_base_pr, event)
    log = capsys.readouterr().out
    assert f"diff {stale_base_pr['main']}..{stale_base_pr['merge']}" in log
    assert "(base: merge commit's first parent)" in log
    assert (
        ci_changed_paths.merge_base_side(stale_base_pr["stale"], stale_base_pr["merge"], event)
        == stale_base_pr["main"]
    )
    assert "python=false\n" in output
    assert "codex=false\n" in output


@pytest.mark.parametrize("head", [None, "0" * 40])
def test_without_a_matching_pr_head_the_payload_base_is_kept(
    stale_base_pr: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    head: str | None,
):
    """No head sha, or one that is not the merge's second parent: fall back to base.sha,
    which can only select more jobs, never fewer."""
    pull_request: dict = {"base": {"sha": stale_base_pr["stale"]}}
    if head:
        pull_request["head"] = {"sha": head}
    output = _run_main(monkeypatch, stale_base_pr, {"pull_request": pull_request})
    assert "(base: pull_request.base.sha)" in capsys.readouterr().out
    assert "python=true\n" in output
    assert "codex=true\n" in output


def test_a_checkout_of_the_pr_head_itself_never_uses_its_parent(
    stale_base_pr: dict[str, str], monkeypatch: pytest.MonkeyPatch
):
    """A non-merge GITHUB_SHA has one parent: its own previous commit must not be the base."""
    event = {"pull_request": {"head": {"sha": stale_base_pr["pr_head"]}}}
    monkeypatch.chdir(stale_base_pr["repo"])
    assert (
        ci_changed_paths.merge_base_side("payload-base", stale_base_pr["pr_head"], event)
        == "payload-base"
    )


def test_an_unreadable_head_keeps_the_payload_base(
    stale_base_pr: dict[str, str], monkeypatch: pytest.MonkeyPatch
):
    """git cannot read the head (not in the repo): keep base.sha, never guess."""
    event = {"pull_request": {"head": {"sha": stale_base_pr["pr_head"]}}}
    monkeypatch.chdir(stale_base_pr["repo"])
    missing = "f" * 40
    assert ci_changed_paths.merge_base_side("payload-base", missing, event) == "payload-base"


def test_a_missing_git_binary_keeps_the_payload_base(monkeypatch: pytest.MonkeyPatch):
    def no_git(*args: object, **kwargs: object) -> None:
        raise FileNotFoundError("git")

    monkeypatch.setattr(ci_changed_paths.subprocess, "run", no_git)
    event = {"pull_request": {"head": {"sha": "head"}}}
    assert ci_changed_paths.merge_base_side("payload-base", "merge", event) == "payload-base"


_ALL_FILTER_PATTERNS = sorted({p for patterns in FILTERS.values() for p in patterns})
_LITERAL_FILTER_PAIRS = sorted(
    (name, pattern)
    for name, patterns in FILTERS.items()
    for pattern in patterns
    if not any(ch in pattern for ch in "*?[")
)
_PATH_STRATEGY = st.one_of(
    st.sampled_from(_ALL_FILTER_PATTERNS),
    st.from_regex(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+){0,4}", fullmatch=True),
)


@given(
    base_paths=st.lists(_PATH_STRATEGY, max_size=10),
    extra_paths=st.lists(_PATH_STRATEGY, max_size=10),
)
def test_adding_paths_never_turns_job_from_run_to_skip(
    base_paths: list[str], extra_paths: list[str]
):
    before = matching_filters(base_paths)
    after = matching_filters(base_paths + extra_paths)
    for name, selected in before.items():
        if selected:
            assert after[name], f"Adding {extra_paths!r} caused {name!r} to skip"


@given(
    pair=st.sampled_from(_LITERAL_FILTER_PAIRS),
    other_paths=st.lists(_PATH_STRATEGY, max_size=8),
    insert_at=st.integers(min_value=0, max_value=8),
)
def test_literal_filter_pattern_always_selects_its_job(
    pair: tuple[str, str], other_paths: list[str], insert_at: int
):
    name, literal_path = pair
    paths = list(other_paths)
    paths.insert(min(insert_at, len(paths)), literal_path)
    assert matching_filters(paths)[name]


@given(
    trigger=st.sampled_from([".github/workflows/ci.yml", "scripts/ci_changed_paths.py"]),
    other_paths=st.lists(_PATH_STRATEGY, max_size=8),
    insert_at=st.integers(min_value=0, max_value=8),
)
def test_ci_or_detector_change_selects_every_job(
    trigger: str, other_paths: list[str], insert_at: int
):
    paths = list(other_paths)
    paths.insert(min(insert_at, len(paths)), trigger)
    assert all(matching_filters(paths).values())


@pytest.mark.parametrize(
    "paths",
    [
        ["README.md"],
        ["docs/guide/setup.md", "docs/assets/flow.png"],
        ["docs/assets/flow.mmd", "docs/assets/demo.mp4", "docs/assets/demo.webm"],
        ["src/cli_agent_orchestrator/skills/cao-contributing/SKILL.md"],
        ["web/src/components/TerminalView.tsx", "web/package-lock.json"],
        ["tui/src/main.rs", "tui/Cargo.toml"],
        ["cao_mcp_apps/src/views/run.tsx"],
        ["changelog.d/1726.Changed.md"],
        [],
    ],
)
def test_python_filter_skips_changes_no_python_code_executes(paths: list[str]):
    assert matching_filters(paths)["python"] is False


@pytest.mark.parametrize(
    "paths",
    [
        ["src/cli_agent_orchestrator/providers/codex.py"],
        ["test/providers/fixtures/codex_idle.txt"],
        ["src/cli_agent_orchestrator/schemas/agent_profile.schema.json"],
        ["pyproject.toml"],
        ["uv.lock"],
        ["Makefile"],
        [".github/workflows/ci.yml"],
        [".github/pr-review/review.py"],
        ["scripts/ci_changed_paths.py"],
        # A path nobody listed selects the job: a forgotten entry must cost CI
        # time, never skip the 3.11 leg.
        ["a-new-top-level-dir/config.yaml"],
        ["docs/guide/setup.md", "src/cli_agent_orchestrator/constants.py"],
        # The workflow examples are Python, even under docs/.
        ["docs/examples/loop_example.py"],
        # Unit tests ast.parse and exec the Python blocks in these.
        ["skills/cao-workflow/SKILL.md"],
        ["src/cli_agent_orchestrator/skills/cao-workflow/SKILL.md"],
        ["docs/workflows.md"],
        ["examples/basics/skills/fixture/sample_note.md"],
    ],
)
def test_python_filter_selects_any_other_change(paths: list[str]):
    assert matching_filters(paths)["python"] is True


def test_the_empty_name_after_the_last_nul_is_not_a_changed_path():
    # `git diff -z` output ends with NUL, so main() passes a trailing "".
    assert matching_filters(["docs/guide/setup.md", ""])["python"] is False
    assert matching_filters([""]) == matching_filters([])


def test_a_docs_only_pull_request_emits_python_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": "base"}}}))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", "head")
    monkeypatch.setattr(
        ci_changed_paths.subprocess,
        "check_output",
        lambda command, **kwargs: b"docs/guide/setup.md\0README.md\0",
    )
    ci_changed_paths.main()
    assert "python=false\n" in output.read_text()
    assert f"unit_matrix={json.dumps(ci_changed_paths.unit_matrix(False))}\n" in output.read_text()


def test_the_unit_matrix_has_one_leg_per_version_and_keeps_the_check_names():
    """One part per version: the jobs stay `Unit Tests (3.11)` and `Unit Tests (3.12)`."""
    assert ci_changed_paths.unit_matrix(True) == {
        "include": [
            {"python-version": "3.11", "part": "1/1", "label": "3.11"},
            {"python-version": "3.12", "part": "1/1", "label": "3.12"},
        ]
    }
    assert ci_changed_paths.unit_matrix(False) == {
        "include": [{"python-version": "3.12", "part": "1/1", "label": "3.12"}]
    }


def test_three_parts_split_only_the_leg_they_are_set_for(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setitem(ci_changed_paths.UNIT_TEST_PARTS, "3.12", 3)
    legs = ci_changed_paths.unit_matrix(True)["include"]
    assert [(leg["part"], leg["label"]) for leg in legs] == [
        ("1/1", "3.11"),
        ("1/3", "3.12, part 1 of 3"),
        ("2/3", "3.12, part 2 of 3"),
        ("3/3", "3.12, part 3 of 3"),
    ]


_REPO = Path(__file__).resolve().parents[1]
# A builtin exec/compile or ast.parse call; `re.compile(` has a dot before it.
_PARSES_PYTHON = re.compile(r"(?<![\w.])(?:ast\.parse|exec|compile)\(")
_MARKDOWN_PATH = re.compile(r"[\w./-]*[\w-]\.md\b")


def _markdown_whose_python_is_parsed() -> dict[str, str]:
    """Each tracked Markdown file with a Python block that a test or example file names
    while it also parses or runs Python source, mapped to that file."""
    tracked = set(subprocess.check_output(["git", "ls-files"], cwd=_REPO, text=True).splitlines())
    found: dict[str, str] = {}
    for source in sorted(tracked):
        if not source.endswith(".py") or not source.startswith(("test/", "examples/")):
            continue
        text = (_REPO / source).read_text(encoding="utf-8", errors="replace")
        if not _PARSES_PYTHON.search(text):
            continue
        folder = Path(source).parent
        for mention in set(_MARKDOWN_PATH.findall(text)):
            # A repo-relative path, or one relative to the file or a folder above it.
            for candidate in [
                Path(mention),
                folder / mention,
                *(up / mention for up in folder.parents),
            ]:
                path = candidate.as_posix()
                if path in tracked:
                    if re.search(r"```py(thon)?\b", (_REPO / path).read_text(encoding="utf-8")):
                        found[path] = source
                    break
    return found


def test_every_markdown_file_whose_python_the_unit_suite_parses_keeps_the_3_11_leg():
    from test.test_authoring_sequence_is_documented import REPO, SKILL_COPIES

    parsed = _markdown_whose_python_is_parsed()
    # This test builds its paths from parts, so the census can't read them.
    parsed.update(
        {
            str(path.relative_to(REPO)): "test/test_authoring_sequence_is_documented.py"
            for path in SKILL_COPIES
        }
    )
    # The census must keep finding the files that motivated it.
    assert {
        "skills/cao-workflow/SKILL.md",
        "docs/workflows.md",
        "examples/basics/skills/fixture/sample_note.md",
    } <= set(parsed)
    missing = {path: by for path, by in parsed.items() if not matching_filters([path])["python"]}
    assert (
        not missing
    ), f"add these to EXCLUDE_EXCEPTIONS['python'] (path: file that parses it): {missing}"


def test_exclude_exceptions_only_name_exclude_filters():
    assert set(EXCLUDE_EXCEPTIONS) <= set(EXCLUDE_FILTERS)


def test_exclude_patterns_do_not_use_double_star_slash():
    for patterns in [*EXCLUDE_FILTERS.values(), *EXCLUDE_EXCEPTIONS.values()]:
        assert all("**/" not in pattern for pattern in patterns)


# ---------------------------------------------------------------------------
# Docs-only pull requests
# ---------------------------------------------------------------------------

PLAIN = "100644"


def _plain(*paths: str) -> list[tuple[str, str, str]]:
    return [(PLAIN, PLAIN, path) for path in paths]


@pytest.mark.parametrize(
    "paths",
    [
        ["README.md"],
        ["README.zh-CN.md", "CONTRIBUTING.md", "DEVELOPMENT.md", "SECURITY.md"],
        ["docs/remote.md"],
        ["docs/feature-map/providers.md", "docs/issues/376-qwen-cli-provider/design.md"],
        ["changelog.d/2165.Fixed.md"],
        ["changelog.d/README.md"],
        ["examples/README.md", "examples/deploy/ec2/README.md"],
        ["examples/deploy/ec2/AGENT-SETUP.md"],
        # the files of #2165
        [
            "changelog.d/2165.Fixed.md",
            "docs/remote.md",
            "examples/deploy/ec2/AGENT-SETUP.md",
            "examples/deploy/ec2/README.md",
        ],
    ],
)
def test_documentation_changes_are_docs_only(paths: list[str]):
    assert docs_only(_plain(*paths))
    # Such a change never selects the 3.11 leg, so a docs-only run is one leg.
    assert matching_filters(paths)["python"] is False


@pytest.mark.parametrize(
    "path",
    [
        # code and configuration
        "src/cli_agent_orchestrator/constants.py",
        "docs/examples/loop_example.py",
        "pyproject.toml",
        ".github/workflows/ci.yml",
        "scripts/ci_changed_paths.py",
        "test/docs_only_skip.txt",
        # Markdown that is shipped, loaded or run
        "src/cli_agent_orchestrator/agent_store/developer.md",
        "src/cli_agent_orchestrator/skills/cao-contributing/SKILL.md",
        "skills/cao-contributing/SKILL.md",
        "skills/cao-contributing/references/pr-gating-workflows.md",
        "agent-plugin/cao-contributor/skills/cao-contributing/SKILL.md",
        "docs/setup/herdr.md",
        "docs/setup/README.md",
        "docs/workflows.md",
        "REVIEW.md",
        ".github/pr-review/pr_reviewer.md",
        ".github/pull_request_template.md",
        "test/README.md",
        "test/providers/fixtures/sample.md",
        "examples/basics/assign/data_analyst.md",
        "examples/basics/skills/python-review-checklist/SKILL.md",
        "examples/basics/skills/fixture/sample_note.md",
        "examples/basics/skills/fixture/README.md",
        "examples/showcases/super-agent/templates/fixer.md",
        "examples/showcases/super-agent/tests/fixtures/review-p3.md",
        "examples/deploy/fleet/conductor/CONDUCTOR.md",
        "docusaurus/docs/intro.md",
        "web/README.md",
        "apps/cao-shelf/README.md",
        # not Markdown, or not a listed name
        "docs/assets/flow.png",
        "docs/assets/flow.mmd",
        "docs/guide.MD",
        "docs/guide.md.py",
        "docs/guide.mdx",
        "changelog.d/2165.Fixed.txt",
        "NEW-TOP-LEVEL.md",
        "readme.md",
        "nested/README.md",
        "examples/deploy/ec2/readme.md",
        "examples/deploy/ec2/README.md.sh",
        "xdocs/page.md",
        "",
    ],
)
def test_anything_else_is_not_documentation(path: str):
    assert not is_documentation(path)
    assert not docs_only(_plain(path))
    # Mixed with documentation it still is not docs-only.
    assert not docs_only(_plain("README.md", path, "changelog.d/1.Fixed.md"))


def test_an_empty_change_is_not_docs_only():
    assert not docs_only([])


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("000000", "120000"),  # a new symlink
        ("100644", "120000"),  # a page replaced by a symlink
        ("120000", "100644"),
        ("100644", "100755"),  # made executable
        ("100755", "100644"),
        ("000000", "160000"),  # a submodule
        ("", ""),
    ],
)
def test_only_a_plain_file_is_documentation(old: str, new: str):
    assert not docs_only([(old, new, "docs/page.md")])
    assert not docs_only([*_plain("README.md"), (old, new, "docs/page.md")])


def test_added_and_deleted_pages_are_docs_only():
    assert docs_only([("000000", PLAIN, "docs/new.md"), (PLAIN, "000000", "docs/old.md")])


def test_the_exceptions_only_narrow_the_list():
    """`may_be_documentation` is what the census watches; every exception is inside it."""
    for pattern in DOCS_ONLY_EXCEPTIONS:
        sample = pattern.replace("*", "page.md")
        assert may_be_documentation(sample) and not is_documentation(sample)
    for path in (
        "README.md",
        "docs/a/b.md",
        "changelog.d/1.Fixed.md",
        "examples/basics/b/README.md",
    ):
        assert may_be_documentation(path) and is_documentation(path)
    assert not may_be_documentation("REVIEW.md")


def test_docs_only_patterns_do_not_use_double_star_slash():
    assert all("**/" not in pattern for pattern in (*DOCS_ONLY, *DOCS_ONLY_EXCEPTIONS))
    # A top-level page is matched by name, never by a pattern that also matches below.
    assert all("/" in pattern for pattern in DOCS_ONLY)
    assert all("/" not in name and "*" not in name for name in DOCS_ONLY_TOP_LEVEL)


@pytest.mark.parametrize(
    ("directory", "expected"),
    [
        ("docs", True),
        ("docs/setup", True),
        ("docs/issues/1153-agent-plugin-lifecycle", True),
        ("changelog.d", True),
        ("examples", True),
        ("examples/deploy/ec2", True),
        ("", False),
        ("src", False),
        ("test", False),
        ("docusaurus/docs", False),
        ("docs-site", False),
        ("examples2", False),
    ],
)
def test_the_folders_a_docs_only_pull_request_can_change(directory: str, expected: bool):
    assert holds_documentation(directory) is expected


def _tracked() -> list[str]:
    return subprocess.check_output(["git", "ls-files"], cwd=_REPO, text=True).splitlines()


def test_every_top_level_page_is_listed_or_left_out_on_purpose():
    top_level = {path for path in _tracked() if "/" not in path and path.endswith(".md")}
    assert top_level - DOCS_ONLY_TOP_LEVEL == {"REVIEW.md"}, (
        "decide whether a new top-level page is documentation (DOCS_ONLY_TOP_LEVEL) or input "
        "to something that runs, and list it there or here"
    )
    assert DOCS_ONLY_TOP_LEVEL <= top_level


def test_no_documentation_path_is_an_agent_profile_a_skill_or_a_fixture():
    """An agent profile and a skill start with a front matter `name:`. Neither they nor
    anything in a fixture, template or prompt folder may count as documentation."""
    offenders = {}
    loaded = {"fixture", "fixtures", "templates", "prompts", "agent_store", "skills", "rules"}
    for path in _tracked():
        if not is_documentation(path):
            continue
        folders = set(Path(path).parts[:-1])
        if folders & loaded and Path(path).name != "README.md":
            offenders[path] = "in a folder of loaded files"
        front_matter = re.match(r"\A---\n(.*?)\n---\n", (_REPO / path).read_text(), re.DOTALL)
        if front_matter and re.search(r"^name:", front_matter.group(1), re.MULTILINE):
            offenders[path] = "has a profile or skill front matter"
    assert not offenders


def test_no_documentation_path_is_shipped_in_the_wheel():
    """`cao` reads what the wheel carries, so a change to it is a product change."""
    import tomllib

    wheel = tomllib.loads((_REPO / "pyproject.toml").read_text())["tool"]["hatch"]["build"][
        "targets"
    ]["wheel"]
    shipped = [*wheel["packages"], *wheel.get("force-include", {})]
    assert "docs/setup" in shipped, "the setup guides moved: update DOCS_ONLY_EXCEPTIONS"
    offenders = [
        path
        for path in _tracked()
        if is_documentation(path)
        and any(path == root or path.startswith(root.rstrip("/") + "/") for root in shipped)
    ]
    assert not offenders


def test_markdown_whose_python_the_suite_parses_is_never_docs_only():
    parsed = _markdown_whose_python_is_parsed()
    assert "docs/workflows.md" in parsed
    assert not [path for path in parsed if is_documentation(path)]


def test_every_documentation_path_keeps_the_3_11_leg_off():
    """`docs_only` is computed only when `python` is false; this keeps the two lists agreeing,
    so a page cannot be documentation and still never get the docs-only run."""
    disagree = [
        path for path in _tracked() if is_documentation(path) and matching_filters([path])["python"]
    ]
    assert not disagree


def _pull_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: Callable[[Path], None]
) -> str:
    """Run main() for a pull request whose merge commit applies ``change`` to a small repo."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "--quiet", "-b", "main")
    _commit_file(repo, "README.md", "start\n")
    _commit_file(repo, "docs/guide.md", "guide\n")
    _commit_file(repo, "docs/setup/herdr.md", "setup\n")
    base = _commit_file(repo, "src/cli_agent_orchestrator/providers/codex.py", "x = 1\n")
    change(repo)
    _git(repo, "add", "--all")
    _git(repo, "commit", "--quiet", "--allow-empty", "-m", "change")
    head = _git(repo, "rev-parse", "HEAD")
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": base}}}))
    output = tmp_path / "output"
    monkeypatch.chdir(repo)
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", head)
    ci_changed_paths.main()
    return output.read_text()


def _write(relpath: str, text: str = "changed\n") -> Callable[[Path], None]:
    def change(repo: Path) -> None:
        (repo / relpath).parent.mkdir(parents=True, exist_ok=True)
        (repo / relpath).write_text(text)

    return change


def _each(*changes: Callable[[Path], None]) -> Callable[[Path], None]:
    def change(repo: Path) -> None:
        for one in changes:
            one(repo)

    return change


def _remove(relpath: str) -> Callable[[Path], None]:
    return lambda repo: (repo / relpath).unlink()


def _rename(source: str, target: str) -> Callable[[Path], None]:
    return lambda repo: (repo / source).rename(repo / target)


def _symlink(relpath: str, target: str) -> Callable[[Path], None]:
    def change(repo: Path) -> None:
        (repo / relpath).unlink(missing_ok=True)
        (repo / relpath).symlink_to(target)

    return change


def _executable(relpath: str) -> Callable[[Path], None]:
    return lambda repo: (repo / relpath).chmod(0o755)


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (_write("docs/guide.md"), "true"),
        (_each(_write("docs/guide.md"), _write("changelog.d/2164.Fixed.md", "- x\n")), "true"),
        (_each(_write("README.md"), _write("examples/deploy/ec2/README.md")), "true"),
        (_remove("docs/guide.md"), "true"),
        (_rename("docs/guide.md", "docs/renamed.md"), "true"),
        # Not documentation, alone or mixed in.
        (_write("docs/setup/herdr.md"), "false"),
        (_each(_write("docs/setup/herdr.md"), _write("changelog.d/2164.Fixed.md")), "false"),
        (
            _each(_write("docs/guide.md"), _write("src/cli_agent_orchestrator/constants.py")),
            "false",
        ),
        (_write("src/cli_agent_orchestrator/agent_store/developer.md"), "false"),
        (_each(_write("docs/guide.md"), _write("skills/cao-contributing/SKILL.md")), "false"),
        # A rename is a delete and an add: code that becomes a page is a code change.
        (_rename("src/cli_agent_orchestrator/providers/codex.py", "docs/codex.md"), "false"),
        (_rename("docs/guide.md", "src/guide.md"), "false"),
        (
            _each(
                _write("docs/guide.md"), _remove("src/cli_agent_orchestrator/providers/codex.py")
            ),
            "false",
        ),
        # A page that is not a plain file.
        (_symlink("docs/link.md", "../src/cli_agent_orchestrator/providers/codex.py"), "false"),
        (_symlink("docs/guide.md", "../README.md"), "false"),
        (_executable("docs/guide.md"), "false"),
        # No change at all.
        (lambda repo: None, "false"),
    ],
    ids=[
        "one-page",
        "page-and-changelog-fragment",
        "top-level-and-example-readme",
        "deleted-page",
        "renamed-page",
        "setup-guide",
        "setup-guide-and-fragment",
        "page-and-python",
        "markdown-under-src",
        "page-and-skill",
        "code-renamed-to-markdown",
        "page-renamed-out-of-docs",
        "page-and-deleted-code",
        "new-symlink",
        "page-replaced-by-symlink",
        "page-made-executable",
        "empty-diff",
    ],
)
def test_a_pull_request_is_docs_only_only_when_every_change_is_documentation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: Callable[[Path], None], expected: str
):
    output = _pull_request(tmp_path, monkeypatch, change)
    assert f"docs_only={expected}\n" in output
    if expected == "true":
        assert "python=false\n" in output
        assert f"unit_matrix={json.dumps(ci_changed_paths.unit_matrix(False))}\n" in output


def _docs_pull_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"base": {"sha": "base"}}}))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_SHA", "head")
    return output


RAW = b":100644 100644 1111111 2222222 M\0docs/guide.md\0"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (RAW, "true"),
        # The second listing fails, is empty, is cut short, or names other paths.
        (subprocess.CalledProcessError(128, "git diff --raw"), "false"),
        (FileNotFoundError("git"), "false"),
        (b"", "false"),
        (b":100644 100644 1111111 2222222 M\0", "false"),
        (b":100644 100644 1111111 M\0docs/guide.md\0", "false"),
        (b"docs/guide.md\0", "false"),
        (b"\xff\xfe\0docs/guide.md\0", "false"),
        (RAW + b":100644 100644 1111111 2222222 M\0src/x.py\0", "false"),
        (b":100644 100644 1111111 2222222 M\0docs/other.md\0", "false"),
    ],
    ids=[
        "agrees",
        "diff-error",
        "no-git",
        "empty",
        "no-path",
        "short-record",
        "not-raw",
        "not-utf8",
        "extra-path",
        "another-path",
    ],
)
def test_any_doubt_about_the_diff_runs_the_full_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: bytes | Exception, expected: str
):
    output = _docs_pull_request(tmp_path, monkeypatch)

    def diff(command: list[str], **kwargs: object) -> bytes:
        if "--raw" not in command:
            return b"docs/guide.md\0"
        if isinstance(raw, Exception):
            raise raw
        return raw

    monkeypatch.setattr(ci_changed_paths.subprocess, "check_output", diff)
    ci_changed_paths.main()
    assert f"docs_only={expected}\n" in output.read_text()
    # The filtered jobs are decided as before, whatever the second listing says.
    assert "python=false\n" in output.read_text()


def test_the_mode_listing_uses_the_same_range_and_no_rename_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    output = _docs_pull_request(tmp_path, monkeypatch)
    commands = []

    def diff(command: list[str], **kwargs: object) -> bytes:
        commands.append(command)
        return RAW if "--raw" in command else b"docs/guide.md\0"

    monkeypatch.setattr(ci_changed_paths.subprocess, "check_output", diff)
    ci_changed_paths.main()
    assert commands == [
        ["git", "diff", "--name-only", "--no-renames", "-z", "base", "head"],
        ["git", "diff", "--raw", "--no-renames", "-z", "base", "head"],
    ]
    assert output.read_text().endswith("docs_only=true\n")


def test_a_docs_pr_behind_main_is_docs_only_by_its_own_change(
    stale_base_pr: dict[str, str], monkeypatch: pytest.MonkeyPatch
):
    """main gained a Python file since the PR's base.sha; the PR itself adds one setup guide
    (not documentation) in the fixture, so add a page on top and judge that."""
    repo = Path(stale_base_pr["repo"])
    _git(repo, "checkout", "--quiet", "-b", "docs-pr-2", stale_base_pr["stale"])
    pr_head = _commit_file(repo, "docs/guide.md", "guide\n")
    _git(repo, "checkout", "--quiet", "--detach", stale_base_pr["main"])
    _git(repo, "merge", "--quiet", "--no-ff", "-m", "merge", pr_head)
    case = {**stale_base_pr, "merge": _git(repo, "rev-parse", "HEAD")}
    event = {"pull_request": {"base": {"sha": stale_base_pr["stale"]}, "head": {"sha": pr_head}}}
    assert "docs_only=true\n" in _run_main(monkeypatch, case, event)
    # Without the PR head the range starts at the stale base and includes main's Python file.
    (repo.parent / "output").unlink()
    stale_event = {"pull_request": {"base": {"sha": stale_base_pr["stale"]}}}
    assert "docs_only=false\n" in _run_main(monkeypatch, case, stale_event)
