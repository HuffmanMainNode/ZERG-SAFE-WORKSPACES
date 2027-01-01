import json
import subprocess
from pathlib import Path

import pytest

from zerg_workspaces.manager import WorkspaceError, WorkspaceManager


def make_repo(root: Path) -> Path:
    repo = root / "repo"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("print('base')\n")
    (repo / "src" / "other.py").write_text("print('other')\n")
    (repo / "src" / "secret.txt").write_text("do-not-expose\n")
    (repo / ".env.local").write_text("SECRET=value\n")
    (repo / "README.md").write_text("repo\n")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-f", "--all"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "initial"], cwd=repo, check=True)
    return repo


def contract_file(root: Path, write_paths=None, read_paths=None, forbidden=None) -> Path:
    contract = {
        "contract_version": "0.2.0", "contract_id": "WS-TASK-001", "parent_intent_id": None,
        "objective": "Modify a bounded source file", "role": "implementer", "runtime_adapter": "codex-cli",
        "dependencies": [], "allowed_read_paths": read_paths or ["src/"],
        "allowed_write_paths": write_paths if write_paths is not None else ["src/app.py"],
        "forbidden_paths": forbidden if forbidden is not None else ["src/secret.txt", ".env*"],
        "network_policy": {"mode": "deny_all", "allowlist": []},
        "budgets": {"max_wall_seconds": 60, "max_tokens_in": 1000, "max_tokens_out": 1000, "max_usd": 1.0, "max_spawned_children": 0},
        "verification_gates": [{"gate_id": "unit", "argv": ["python", "-m", "pytest", "-q"], "expected_exit_codes": [0], "required": True}],
    }
    path = root / "task.json"
    path.write_text(json.dumps(contract), encoding="utf-8")
    return path


def create_workspace(tmp_path: Path, **kwargs):
    tmp_path.mkdir(parents=True, exist_ok=True)
    repo = make_repo(tmp_path)
    contract = contract_file(tmp_path, **kwargs)
    manager = WorkspaceManager(tmp_path / "state")
    manifest = manager.create(repo, contract)
    return manager, repo, manifest


def test_create_filters_git_forbidden_and_unreadable_files(tmp_path: Path):
    manager, repo, manifest = create_workspace(tmp_path)
    view = Path(manifest["workspace_path"])
    assert (view / "src" / "app.py").exists()
    assert (view / "src" / "other.py").exists()
    assert not (view / "src" / "secret.txt").exists()
    assert not (view / ".env.local").exists()
    assert not (view / ".git").exists()
    assert manifest["state"] == "ALLOCATED"


def test_audit_exports_allowed_patch_without_deleting_filtered_secret(tmp_path: Path):
    manager, repo, manifest = create_workspace(tmp_path, write_paths=["src/"])
    view = Path(manifest["workspace_path"])
    (view / "src" / "app.py").write_text("print('changed')\n")
    audit = manager.audit(manifest["workspace_id"])
    assert audit["scope_result"] == "PASS"
    assert audit["patch_sha256"]
    assert Path(manager._paths(manifest["workspace_id"])["patch"]).exists()
    source_clone = Path(manager._paths(manifest["workspace_id"])["source"])
    assert (source_clone / "src" / "secret.txt").read_text() == "do-not-expose\n"
    assert (repo / "src" / "app.py").read_text() == "print('base')\n"


def test_audit_rejects_out_of_scope_modification_and_does_not_export(tmp_path: Path):
    manager, _, manifest = create_workspace(tmp_path)
    view = Path(manifest["workspace_path"])
    (view / "src" / "other.py").write_text("print('tampered')\n")
    audit = manager.audit(manifest["workspace_id"])
    assert audit["scope_result"] == "FAIL"
    assert "src/other.py" in audit["out_of_scope_paths"]
    source_clone = Path(manager._paths(manifest["workspace_id"])["source"])
    assert (source_clone / "src" / "other.py").read_text() == "print('other')\n"


def test_audit_rejects_forbidden_file_created_inside_writable_directory(tmp_path: Path):
    manager, _, manifest = create_workspace(tmp_path, write_paths=["src/"])
    view = Path(manifest["workspace_path"])
    (view / "src" / "secret.txt").write_text("new secret\n")
    audit = manager.audit(manifest["workspace_id"])
    assert audit["scope_result"] == "FAIL"
    assert "src/secret.txt" in audit["out_of_scope_paths"]


def test_audit_rejects_symlink_creation(tmp_path: Path):
    manager, _, manifest = create_workspace(tmp_path, write_paths=["src/"])
    view = Path(manifest["workspace_path"])
    try:
        (view / "src" / "link").symlink_to(Path("/etc/passwd"))
    except OSError:
        pytest.skip("symlink creation unavailable")
    audit = manager.audit(manifest["workspace_id"])
    assert audit["scope_result"] == "FAIL"
    assert "src/link" in audit["symlink_paths"]


def test_create_rejects_dirty_source_repository(tmp_path: Path):
    repo = make_repo(tmp_path)
    (repo / "README.md").write_text("dirty\n")
    manager = WorkspaceManager(tmp_path / "state")
    with pytest.raises(WorkspaceError, match="clean working tree"):
        manager.create(repo, contract_file(tmp_path))


def test_create_rejects_missing_read_path(tmp_path: Path):
    repo = make_repo(tmp_path)
    manager = WorkspaceManager(tmp_path / "state")
    with pytest.raises(WorkspaceError, match="does not exist"):
        manager.create(repo, contract_file(tmp_path, read_paths=["missing/"]))


def test_create_rejects_symlink_in_declared_scope(tmp_path: Path):
    repo = make_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (repo / "src" / "escape").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable")
    subprocess.run(["git", "config", "core.symlinks", "true"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-f", "--all"], cwd=repo, check=True)
    indexed = subprocess.run(
        ["git", "ls-files", "-s", "src/escape"], cwd=repo,
        capture_output=True, text=True, check=True,
    )
    if not indexed.stdout.startswith("120000 "):
        pytest.skip("Git does not preserve symlink mode on this runner")
    subprocess.run(["git", "commit", "-qm", "add symlink"], cwd=repo, check=True)
    manager = WorkspaceManager(tmp_path / "state")
    with pytest.raises(WorkspaceError, match="symlink"):
        manager.create(repo, contract_file(tmp_path, read_paths=["src/"]))


def test_docker_command_has_required_isolation_and_write_mounts(tmp_path: Path, monkeypatch):
    manager, _, manifest = create_workspace(tmp_path)
    paths = manager._paths(manifest["workspace_id"])
    import zerg_workspaces.manager as module
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    calls = []
    def fake_run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout="1000:1000\n" if "inspect" in args else "ok\n", stderr="")
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    command = manager._docker_command(manifest, paths, "python:3.11@sha256:" + "a" * 64, ["python", "-c", "print(1)"], 768, 1.0)
    joined = " ".join(command)
    assert "--network none" in joined
    assert "--read-only" in joined
    assert "--cap-drop ALL" in joined
    assert "--pull=never" in joined
    assert "--memory-swap 768m" in joined
    assert "target=/workspace,readonly" in joined
    assert "target=/workspace/src/app.py" in joined
    assert len(calls) == 2


def test_docker_requires_digest_pinned_image(tmp_path: Path):
    manager, _, manifest = create_workspace(tmp_path)
    with pytest.raises(WorkspaceError, match="digest"):
        manager._docker_command(manifest, manager._paths(manifest["workspace_id"]), "python:latest", ["python"], 768, 1.0)


def test_docker_missing_fails_closed(tmp_path: Path, monkeypatch):
    manager, _, manifest = create_workspace(tmp_path)
    import zerg_workspaces.manager as module
    monkeypatch.setattr(module.shutil, "which", lambda name: None)
    with pytest.raises(WorkspaceError, match="Docker CLI is unavailable"):
        manager._docker_command(manifest, manager._paths(manifest["workspace_id"]), "python:3.11@sha256:" + "a" * 64, ["python"], 768, 1.0)


def test_dispose_allocated_workspace(tmp_path: Path):
    manager, _, manifest = create_workspace(tmp_path)
    root = manager._paths(manifest["workspace_id"])["root"]
    manager.dispose(manifest["workspace_id"])
    assert not root.exists()


def test_active_workspace_requires_container_recovery_before_audit(tmp_path: Path):
    manager, _, manifest = create_workspace(tmp_path)
    manifest["state"] = "ACTIVE"
    paths = manager._paths(manifest["workspace_id"])
    paths["cid"].write_text("container-123\n")
    manager._write_manifest(paths, manifest)
    with pytest.raises(WorkspaceError, match="may still be running"):
        manager.audit(manifest["workspace_id"])


def test_recover_terminates_orphan_container_before_audit(tmp_path: Path, monkeypatch):
    manager, _, manifest = create_workspace(tmp_path)
    manifest["state"] = "ACTIVE"
    paths = manager._paths(manifest["workspace_id"])
    paths["cid"].write_text("container-123\n")
    manager._write_manifest(paths, manifest)
    import zerg_workspaces.manager as module
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    inspections = iter([
        subprocess.CompletedProcess(["docker", "inspect"], 0, stdout="true\n", stderr=""),
        subprocess.CompletedProcess(
            ["docker", "inspect"], 1, stdout="", stderr="Error: No such object: container-123"
        ),
    ])
    calls = []
    def fake_run(args, **kwargs):
        calls.append(args)
        if args and args[0] == "git":
            if "diff" in args and not kwargs.get("text"):
                return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        if len(args) > 1 and args[1] == "inspect":
            return next(inspections)
        return subprocess.CompletedProcess(args, 0, stdout="ok\n", stderr="")
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    audit = manager.recover(manifest["workspace_id"])
    assert audit["scope_result"] == "PASS"
    assert any("kill" in call for call in calls)
    assert not paths["cid"].exists()


def test_recovery_fails_closed_if_docker_daemon_unavailable(tmp_path: Path, monkeypatch):
    manager, _, manifest = create_workspace(tmp_path)
    manifest["state"] = "ACTIVE"
    paths = manager._paths(manifest["workspace_id"])
    paths["cid"].write_text("container-123\n")
    manager._write_manifest(paths, manifest)
    import zerg_workspaces.manager as module
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 1, stdout="", stderr="daemon down"))
    with pytest.raises(WorkspaceError, match="Docker daemon unavailable"):
        manager.recover(manifest["workspace_id"])
    assert manager.inspect(manifest["workspace_id"])["state"] == "ACTIVE"


def test_clone_has_no_remote_and_git_metadata_is_not_worker_visible(tmp_path: Path):
    manager, _, manifest = create_workspace(tmp_path)
    paths = manager._paths(manifest["workspace_id"])
    remotes = subprocess.run(["git", "remote", "-v"], cwd=paths["source"], capture_output=True, text=True, check=True)
    assert remotes.stdout.strip() == ""
    assert not (paths["view"] / ".git").exists()


def test_git_lfs_filter_is_rejected(tmp_path: Path):
    repo = make_repo(tmp_path)
    (repo / ".gitattributes").write_text("*.bin filter=lfs diff=lfs merge=lfs -text\n")
    subprocess.run(["git", "add", ".gitattributes"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "add lfs filter"], cwd=repo, check=True)
    manager = WorkspaceManager(tmp_path / "state")
    with pytest.raises(WorkspaceError, match="Git LFS"):
        manager.create(repo, contract_file(tmp_path))


def test_submodules_are_rejected(tmp_path: Path):
    repo = make_repo(tmp_path)
    (repo / ".gitmodules").write_text('[submodule "module"]\n\tpath = module\n\turl = https://example.invalid/module\n')
    subprocess.run(["git", "add", ".gitmodules"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "add submodule metadata"], cwd=repo, check=True)
    manager = WorkspaceManager(tmp_path / "state")
    with pytest.raises(WorkspaceError, match="submodules"):
        manager.create(repo, contract_file(tmp_path))


def test_write_scope_cannot_overlap_forbidden_path(tmp_path: Path):
    repo = make_repo(tmp_path)
    manager = WorkspaceManager(tmp_path / "state")
    with pytest.raises(WorkspaceError, match="forbidden"):
        manager.create(repo, contract_file(tmp_path, write_paths=["src/secret.txt"]))


def test_manifest_schema_rejects_invalid_network_policy(tmp_path: Path):
    manager, _, manifest = create_workspace(tmp_path)
    paths = manager._paths(manifest["workspace_id"])
    invalid = dict(manifest)
    invalid["network_policy"] = "ALLOW"
    with pytest.raises(WorkspaceError, match="manifest schema"):
        manager._write_manifest(paths, invalid)
    assert manager.inspect(manifest["workspace_id"])["network_policy"] == "DENY"


def test_workspace_manifest_fixture_conforms_to_draft_2020_12_schema():
    from jsonschema import Draft202012Validator, FormatChecker
    schema = json.loads((Path(__file__).parents[1] / "src" / "zerg_workspaces" / "schemas" / "workspace-manifest.schema.json").read_text())
    fixture = json.loads((Path(__file__).parent / "fixtures" / "workspace-manifest.schema-valid-only.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(fixture)


def test_candidate_patch_applies_to_separate_verification_workspace(tmp_path: Path):
    worker_manager, repo, worker = create_workspace(tmp_path / "worker", write_paths=["src/app.py"])
    worker_view = Path(worker["workspace_path"])
    (worker_view / "src" / "app.py").write_text("print('candidate')\\n")
    worker_audit = worker_manager.audit(worker["workspace_id"])
    assert worker_audit["scope_result"] == "PASS"
    worker_patch = worker_manager._paths(worker["workspace_id"])["patch"]

    verifier_root = tmp_path / "verifier"
    verifier_root.mkdir()
    verifier_contract = contract_file(verifier_root, write_paths=[], read_paths=["src/"])
    verifier_manager = WorkspaceManager(verifier_root / "state")
    verifier = verifier_manager.create(repo, verifier_contract)
    applied = verifier_manager.apply_patch(
        verifier["workspace_id"], worker_patch, worker_audit["patch_sha256"], ["src/app.py"]
    )
    assert applied["state"] == "CANDIDATE_APPLIED"
    assert Path(applied["workspace_path"], "src", "app.py").read_text() == "print('candidate')\\n"
    assert applied["candidate_patch_sha256"] == worker_audit["patch_sha256"]
    audit = verifier_manager.audit(verifier["workspace_id"])
    assert audit["scope_result"] == "PASS"
    assert audit["patch_sha256"] == worker_audit["patch_sha256"]


def test_candidate_patch_digest_mismatch_is_rejected(tmp_path: Path):
    worker_manager, repo, worker = create_workspace(tmp_path / "worker", write_paths=["src/app.py"])
    view = Path(worker["workspace_path"])
    (view / "src" / "app.py").write_text("print('candidate')\\n")
    audit = worker_manager.audit(worker["workspace_id"])
    verifier_root = tmp_path / "verifier"
    verifier_root.mkdir()
    verifier_contract = contract_file(verifier_root, write_paths=[], read_paths=["src/"])
    verifier_manager = WorkspaceManager(verifier_root / "state")
    verifier = verifier_manager.create(repo, verifier_contract)
    with pytest.raises(WorkspaceError, match="SHA-256"):
        verifier_manager.apply_patch(verifier["workspace_id"], worker_manager._paths(worker["workspace_id"])["patch"], "0" * 64, ["src/app.py"])


def test_execute_verifies_container_cleanup_when_supervisor_report_is_missing(
    tmp_path: Path, monkeypatch
):
    manager, _, manifest = create_workspace(tmp_path)
    paths = manager._paths(manifest["workspace_id"])
    import zerg_workspaces.manager as module

    monkeypatch.setattr(
        module.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in {"docker", "zerg-gov"} else None,
    )
    monkeypatch.setattr(
        manager,
        "_docker_command",
        lambda *args: ["/usr/bin/docker", "run", "container-image"],
    )
    inspections = iter([
        subprocess.CompletedProcess(
            ["docker", "inspect"], 0, stdout="true\n", stderr=""
        ),
        subprocess.CompletedProcess(
            ["docker", "inspect"], 1, stdout="", stderr="Error: No such object: container-123"
        ),
    ])
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        if args[0] == "/usr/bin/zerg-gov":
            paths["cid"].write_text("container-123\n")
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="supervisor crashed")
        if args[0] == "/usr/bin/docker":
            if args[1] == "info":
                return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")
            if args[1] == "inspect":
                return next(inspections)
            if args[1] == "rm":
                return subprocess.CompletedProcess(
                    args, 1, stdout="", stderr="Error response from daemon: No such container: container-123"
                )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")
        if args[0] == "git":
            if "diff" in args and not kwargs.get("text"):
                return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected subprocess: {args}")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    manager.execute(
        manifest["workspace_id"], "image@sha256:" + "a" * 64,
        ["python", "-c", "pass"], 30,
    )
    assert any(call[:2] == ["/usr/bin/docker", "kill"] for call in calls)
    assert any(call[:2] == ["/usr/bin/docker", "rm"] for call in calls)
    assert not paths["cid"].exists()
