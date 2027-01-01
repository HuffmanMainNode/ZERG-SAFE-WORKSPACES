"""Provision isolated repository views and audit worker changes.

Execution is supported through Docker with a digest-pinned, non-root image.
The workspace is mounted read-only, with only declared write scopes mounted
read-write. Network is disabled and the container root filesystem is read-only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker


class WorkspaceError(ValueError):
    """Raised when workspace provisioning or execution must be rejected."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _git_environment() -> dict[str, str]:
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "PATHEXT", "COMSPEC", "LANG", "LC_ALL"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
                "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"})
    return env


def run_git(args: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess:
    command = ["git", "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}", *args]
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, env=_git_environment())
    if check and result.returncode:
        raise WorkspaceError(f"git {' '.join(args[:3])} failed: {(result.stderr or result.stdout).strip()}")
    return result


def _load_contract(path: Path) -> dict[str, Any]:
    try:
        from zerg_contracts.validation import validate_file
        contract, errors = validate_file(path)
    except ImportError as exc:
        raise WorkspaceError("zerg-contracts package is required; workspace creation fails closed") from exc
    except Exception as exc:
        raise WorkspaceError(f"contract validation rejected: {exc}") from exc
    if errors:
        raise WorkspaceError(f"contract validation rejected: {errors[0]}")
    if not isinstance(contract, dict):
        raise WorkspaceError("contract root must be an object")
    return contract


def _contract_scopes(contract: dict[str, Any]) -> tuple[list[str], list[str], list[str], str, str]:
    if contract.get("contract_version") == "0.1.0":
        permissions = contract.get("permissions", {})
        reads = permissions.get("read_paths", [])
        writes = permissions.get("write_paths", [])
        network = permissions.get("network", "deny")
        task_id = contract.get("task_id")
        worker_role = contract.get("worker_role", "unknown")
        forbidden = contract.get("forbidden_paths", [])
        if network != "deny":
            raise WorkspaceError("only deny-all network policy is currently supported")
    elif contract.get("contract_version") == "0.2.0":
        reads = contract.get("allowed_read_paths", [])
        writes = contract.get("allowed_write_paths", [])
        forbidden = contract.get("forbidden_paths", [])
        network_policy = contract.get("network_policy", {})
        if network_policy.get("mode") != "deny_all":
            raise WorkspaceError("only network_policy.mode=deny_all is currently supported")
        task_id = contract.get("contract_id")
        worker_role = contract.get("role", "unknown")
    else:
        raise WorkspaceError("unsupported contract version")
    if not isinstance(reads, list) or not reads or not all(isinstance(p, str) and p for p in reads):
        raise WorkspaceError("contract must declare non-empty allowed read paths")
    if not isinstance(writes, list) or not all(isinstance(p, str) and p for p in writes):
        raise WorkspaceError("contract write paths must be an array of paths")
    if not isinstance(forbidden, list) or not all(isinstance(p, str) and p for p in forbidden):
        raise WorkspaceError("contract forbidden paths must be an array")
    for pattern in forbidden:
        _normalize_forbidden(pattern)
    for raw_write in writes:
        write_path, _ = _relative_scope(raw_write)
        if _is_forbidden(write_path, forbidden):
            raise WorkspaceError(f"write scope overlaps a forbidden path: {write_path}")
    return reads, writes, forbidden, str(task_id), str(worker_role)


def _relative_scope(raw: str, allow_root: bool = False) -> tuple[str, bool]:
    if allow_root and raw in (".", "./"):
        return ".", True
    if not isinstance(raw, str) or not raw or raw.startswith("/") or "\\" in raw or re.match(r"^[A-Za-z]:", raw):
        raise WorkspaceError(f"scope must be repository-relative POSIX syntax: {raw!r}")
    is_directory = raw.endswith("/")
    normalized = raw[:-1] if is_directory else raw
    parts = normalized.split("/")
    pure = PurePosixPath(normalized)
    if any(part in ("", ".", "..") for part in parts) or pure.is_absolute() or ".git" in parts:
        raise WorkspaceError(f"unsafe scope path: {raw!r}")
    if any(any(char in part for char in "*?[]") for part in parts):
        raise WorkspaceError(f"wildcards are not permitted in read/write scopes: {raw!r}")
    return pure.as_posix(), is_directory


def _resolve_scope(source: Path, relative: str) -> Path:
    root = source.resolve(strict=True)
    candidate = root if relative == "." else root / PurePosixPath(relative)
    current = root
    if relative != ".":
        for part in PurePosixPath(relative).parts:
            current = current / part
            if current.is_symlink():
                raise WorkspaceError(f"symlink component in declared scope: {relative}")
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise WorkspaceError(f"declared scope escapes repository root: {relative}") from exc
    return candidate


def _normalize_forbidden(pattern: str) -> str:
    if not isinstance(pattern, str) or not pattern or pattern.startswith("/") or "\\" in pattern or re.match(r"^[A-Za-z]:", pattern):
        raise WorkspaceError(f"invalid forbidden path pattern: {pattern!r}")
    parts = pattern.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in parts) or ".git" in parts:
        raise WorkspaceError(f"unsafe forbidden path pattern: {pattern!r}")
    return pattern.rstrip("/")


def _is_forbidden(relative: str, patterns: list[str]) -> bool:
    for raw in patterns:
        pattern = _normalize_forbidden(raw)
        if fnmatchcase(relative, pattern):
            return True
        if not any(char in pattern for char in "*?[") and (relative == pattern or relative.startswith(pattern + "/")):
            return True
    return False


def _copy_selected(source: Path, view: Path, reads: list[str], writes: list[str], forbidden: list[str]) -> list[dict[str, str]]:
    selected: dict[str, bool] = {}
    for raw in reads:
        rel, is_dir = _relative_scope(raw, allow_root=True)
        selected[rel] = is_dir
    for raw in writes:
        rel, is_dir = _relative_scope(raw)
        selected[rel] = selected.get(rel, False) or is_dir
    for rel, is_dir in selected.items():
        src = _resolve_scope(source, rel)
        if not src.exists() and not src.is_symlink():
            if rel in {_relative_scope(w)[0] for w in writes}:
                target = view / PurePosixPath(rel)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.touch(exist_ok=True)
                continue
            raise WorkspaceError(f"declared read path does not exist: {rel}")
        if src.is_symlink():
            raise WorkspaceError(f"symlink in declared scope is not supported: {rel}")
        if src.is_file():
            if not _is_forbidden(rel, forbidden):
                dst = view / PurePosixPath(rel)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            continue
        if not src.is_dir():
            raise WorkspaceError(f"unsupported filesystem object in scope: {rel}")
        for current, dirs, files in os.walk(src, followlinks=False):
            current_path = Path(current)
            relative_dir = current_path.relative_to(source).as_posix()
            if relative_dir == ".":
                relative_dir = ""
            dirs[:] = sorted(d for d in dirs if d != ".git")
            for name in list(dirs):
                child = current_path / name
                rel_child = (Path(relative_dir) / name).as_posix() if relative_dir else name
                if child.is_symlink():
                    raise WorkspaceError(f"symlink in declared scope is not supported: {rel_child}")
                if _is_forbidden(rel_child, forbidden):
                    dirs.remove(name)
            dst_dir = view / relative_dir if relative_dir else view
            dst_dir.mkdir(parents=True, exist_ok=True)
            for name in files:
                child = current_path / name
                rel_child = (Path(relative_dir) / name).as_posix() if relative_dir else name
                if child.is_symlink():
                    raise WorkspaceError(f"symlink in declared scope is not supported: {rel_child}")
                if _is_forbidden(rel_child, forbidden):
                    continue
                shutil.copy2(child, dst_dir / name)
    write_scopes = []
    for raw in writes:
        rel, directory_hint = _relative_scope(raw)
        _resolve_scope(source, rel)
        view_path = view / PurePosixPath(rel)
        if not view_path.exists():
            view_path.parent.mkdir(parents=True, exist_ok=True)
            if directory_hint:
                view_path.mkdir(exist_ok=True)
            else:
                view_path.touch()
        if view_path.is_symlink():
            raise WorkspaceError(f"write scope resolves through a symlink: {rel}")
        is_dir = view_path.is_dir() or directory_hint
        write_scopes.append({"path": rel, "kind": "directory" if is_dir else "file"})
    return write_scopes


def _snapshot(view: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for current, dirs, files in os.walk(view, followlinks=False):
        current_path = Path(current)
        for name in dirs + files:
            path = current_path / name
            rel = path.relative_to(view).as_posix()
            if path.is_symlink():
                snapshot[rel] = "SYMLINK:" + os.readlink(path)
            elif path.is_file():
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                snapshot[rel] = digest.hexdigest()
            elif path.is_dir():
                snapshot[rel] = "DIRECTORY"
    return snapshot


def _path_in_write_scope(path: str, scopes: list[dict[str, str]]) -> bool:
    for scope in scopes:
        base = scope["path"]
        if scope["kind"] == "directory" and (path == base or path.startswith(base + "/")):
            return True
        if scope["kind"] == "file" and path == base:
            return True
    return False


def _safe_copy_back(view: Path, source: Path, changed_paths: list[str]) -> None:
    existing = [path for path in changed_paths if (view / PurePosixPath(path)).exists()]
    deleted = [path for path in changed_paths if not (view / PurePosixPath(path)).exists()]
    for rel in sorted(existing, key=lambda item: (item.count("/"), item)):
        src = view / PurePosixPath(rel)
        dst = source / PurePosixPath(rel)
        if src.is_symlink() or dst.is_symlink():
            raise WorkspaceError(f"symlink encountered during patch export: {rel}")
        if src.is_dir():
            if dst.exists() and not dst.is_dir():
                dst.unlink()
            dst.mkdir(parents=True, exist_ok=True)
        elif src.is_file():
            if dst.exists() and dst.is_dir():
                shutil.rmtree(dst)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    for rel in sorted(deleted, key=lambda item: (item.count("/"), item), reverse=True):
        dst = source / PurePosixPath(rel)
        if dst.is_symlink():
            raise WorkspaceError(f"symlink encountered during patch export: {rel}")
        if dst.is_dir():
            shutil.rmtree(dst)
        elif dst.exists():
            dst.unlink()


def _docker_container_missing(result: subprocess.CompletedProcess) -> bool:
    message = (result.stderr or "").lower()
    return "no such object" in message or "no such container" in message


class WorkspaceManager:
    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        schema_path = Path(__file__).parent / "schemas" / "workspace-manifest.schema.json"
        self.manifest_validator = Draft202012Validator(json.loads(schema_path.read_text(encoding="utf-8")), format_checker=FormatChecker())
        if os.name != "nt":
            self.state_dir.chmod(0o700)

    def _paths(self, workspace_id: str) -> dict[str, Path]:
        if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", workspace_id):
            raise WorkspaceError("invalid workspace ID")
        root = self.state_dir / workspace_id
        return {"root": root, "manifest": root / "manifest.json", "source": root / "source", "view": root / "view", "baseline": root / "baseline.json", "patch": root / "patch.diff", "report": root / "execution-report.json", "cid": root / "container.cid"}

    def _load(self, workspace_id: str) -> tuple[dict[str, Any], dict[str, Path]]:
        paths = self._paths(workspace_id)
        try:
            manifest = json.loads(paths["manifest"].read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise WorkspaceError(f"workspace manifest unavailable: {exc}") from exc
        return manifest, paths

    def create(self, repository: str | Path, contract_file: str | Path) -> dict[str, Any]:
        repo = Path(repository).expanduser().resolve(strict=True)
        contract_path = Path(contract_file).expanduser().resolve(strict=True)
        if not (repo / ".git").exists():
            raise WorkspaceError("repository must be a Git working tree")
        if (repo / ".gitmodules").exists():
            raise WorkspaceError("Git submodules are not supported in this workspace release")
        tracked_paths = run_git(["ls-files", "-z"], repo).stdout.split("\0")
        for relative in tracked_paths:
            if relative.endswith(".gitattributes"):
                attributes = repo / PurePosixPath(relative)
                if attributes.is_file() and "filter=lfs" in attributes.read_text(encoding="utf-8", errors="ignore"):
                    raise WorkspaceError("Git LFS filters are not supported in this workspace release")
        status = run_git(["status", "--porcelain", "--untracked-files=all"], repo)
        if status.stdout.strip():
            raise WorkspaceError("source repository must have a clean working tree")
        contract = _load_contract(contract_path)
        declared_repository = contract.get("repository")
        if declared_repository and Path(declared_repository.get("root", "")).resolve(strict=False) != repo:
            raise WorkspaceError("contract repository.root does not match requested repository")
        reads, writes, forbidden, task_id, role = _contract_scopes(contract)
        declared_scopes = [
            _relative_scope(raw, allow_root=True)
            for raw in reads
        ] + [
            _relative_scope(raw)
            for raw in writes
        ]
        index_entries = run_git(["ls-files", "-s", "-z"], repo).stdout.split("\0")
        for entry in index_entries:
            if not entry or "\t" not in entry:
                continue
            metadata, indexed_path = entry.split("\t", 1)
            mode = metadata.split(" ", 1)[0]
            if mode != "120000":
                continue
            for scope_path, directory_hint in declared_scopes:
                overlaps = (
                    scope_path == "."
                    or indexed_path == scope_path
                    or scope_path.startswith(indexed_path + "/")
                    or (directory_hint and indexed_path.startswith(scope_path + "/"))
                )
                if overlaps:
                    raise WorkspaceError(
                        f"tracked symlink overlaps a declared workspace scope: {indexed_path}"
                    )
        workspace_id = str(uuid.uuid4())
        paths = self._paths(workspace_id)
        paths["root"].mkdir(parents=True, mode=0o700)
        try:
            base_commit = run_git(["rev-parse", "HEAD"], repo).stdout.strip()
            run_git(["clone", "--local", "--no-hardlinks", "--no-checkout", str(repo), str(paths["source"])], repo.parent)
            source = paths["source"]
            (source / ".git" / "config").write_text(
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n",
                encoding="utf-8",
            )
            run_git(["checkout", "--detach", base_commit], source)
            hooks = source / ".git" / "hooks"
            if hooks.exists():
                shutil.rmtree(hooks)
            paths["view"].mkdir()
            write_scopes = _copy_selected(source, paths["view"], reads, writes, forbidden)
            baseline = _snapshot(paths["view"])
            paths["baseline"].write_text(json.dumps(baseline, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            manifest = {
                "schema_version": "0.2.0", "workspace_id": workspace_id,
                "task_id": task_id, "worker_role": role, "repository_path": str(repo),
                "base_commit": base_commit, "source_path": str(source), "workspace_path": str(paths["view"]),
                "read_paths": reads, "write_scopes": write_scopes, "forbidden_paths": forbidden,
                "network_policy": "DENY", "isolation_level": "LOGICAL",
                "state": "ALLOCATED", "created_at": utc_now(), "updated_at": utc_now(),
            }
            self._write_manifest(paths, manifest)
            return manifest
        except Exception:
            shutil.rmtree(paths["root"], ignore_errors=True)
            raise

    def apply_patch(self, workspace_id: str, patch_file: str | Path, expected_sha256: str,
                    authorized_write_paths: list[str]) -> dict[str, Any]:
        manifest, paths = self._load(workspace_id)
        if manifest["state"] != "ALLOCATED":
            raise WorkspaceError(f"candidate patch can only be applied to ALLOCATED workspaces, got {manifest['state']}")
        patch_path = Path(patch_file).expanduser().resolve(strict=True)
        patch_bytes = patch_path.read_bytes()
        patch_hash = hashlib.sha256(patch_bytes).hexdigest()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or patch_hash != expected_sha256:
            raise WorkspaceError("candidate patch SHA-256 does not match expected digest")
        if not authorized_write_paths:
            raise WorkspaceError("candidate patch application requires the originating contract write scopes")
        source = paths["source"]
        run_git(["apply", "--check", str(patch_path)], source)
        run_git(["apply", str(patch_path)], source)
        tracked = run_git(["diff", "--name-only", "-z", manifest["base_commit"]], source).stdout.split("\0")
        untracked = run_git(["ls-files", "--others", "--exclude-standard", "-z"], source).stdout.split("\0")
        changed = sorted(set(path for path in tracked + untracked if path))
        scopes = []
        for raw in authorized_write_paths:
            rel, directory_hint = _relative_scope(raw)
            source_path = _resolve_scope(source, rel)
            tree_type = run_git(["cat-file", "-t", f"{manifest['base_commit']}:{rel}"], source, check=False).stdout.strip()
            is_directory = directory_hint or source_path.is_dir() or tree_type == "tree"
            scopes.append({"path": rel, "kind": "directory" if is_directory else "file"})
        forbidden = manifest["forbidden_paths"]
        out_of_scope = [path for path in changed if not _path_in_write_scope(path, scopes) or _is_forbidden(path, forbidden)]
        symlinks = [path for path in changed if (source / PurePosixPath(path)).is_symlink()]
        if not changed or out_of_scope or symlinks:
            raise WorkspaceError(f"candidate patch rejected: changed={changed}, out_of_scope={out_of_scope}, symlinks={symlinks}")
        writes = [scope["path"] + ("/" if scope["kind"] == "directory" else "") for scope in manifest["write_scopes"]]
        shutil.rmtree(paths["view"])
        paths["view"].mkdir()
        _copy_selected(source, paths["view"], manifest["read_paths"], writes, forbidden)
        baseline = _snapshot(paths["view"])
        paths["baseline"].write_text(json.dumps(baseline, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        manifest["state"] = "CANDIDATE_APPLIED"
        manifest["candidate_patch_sha256"] = patch_hash
        manifest["candidate_paths"] = changed
        manifest["candidate_applied_at"] = utc_now()
        self._write_manifest(paths, manifest)
        return manifest

    def _write_manifest(self, paths: dict[str, Path], manifest: dict[str, Any]) -> None:
        manifest["updated_at"] = utc_now()
        errors = sorted(self.manifest_validator.iter_errors(manifest), key=lambda error: list(error.absolute_path))
        if errors:
            raise WorkspaceError(f"workspace manifest schema validation failed: {errors[0].message}")
        temporary = paths["manifest"].with_suffix(".json.tmp")
        temporary.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, paths["manifest"])

    def _docker_command(self, manifest: dict[str, Any], paths: dict[str, Path], image: str,
                        argv: list[str], memory_mb: int, cpus: float) -> list[str]:
        if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", image):
            raise WorkspaceError("Docker image must be pinned by an immutable sha256 digest")
        import math
        if isinstance(memory_mb, bool) or not isinstance(memory_mb, int) or memory_mb < 128:
            raise WorkspaceError("container memory must be an integer of at least 128 MiB")
        if not math.isfinite(cpus) or cpus <= 0:
            raise WorkspaceError("container CPU quota must be finite and positive")
        docker = shutil.which("docker")
        if not docker:
            raise WorkspaceError("Docker CLI is unavailable; execution fails closed")
        info = subprocess.run([docker, "info"], capture_output=True, text=True)
        if info.returncode:
            raise WorkspaceError("Docker daemon is unavailable; execution fails closed")
        inspect = subprocess.run([docker, "image", "inspect", "--format", "{{.Config.User}}", image], capture_output=True, text=True)
        if inspect.returncode:
            raise WorkspaceError("pinned Docker image is not present locally; automatic image pulls are disabled")
        image_user = inspect.stdout.strip()
        image_user_name = image_user.split(":", 1)[0]
        if image_user_name in ("", "0", "root"):
            raise WorkspaceError("Docker image must declare a non-root USER")
        view = paths["view"]
        if "," in str(view):
            raise WorkspaceError("workspace paths containing commas are unsupported by Docker mount syntax")
        command = [docker, "run", "--rm", "--pull=never", "--network", "none", "--read-only",
                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128",
                   "--memory", f"{memory_mb}m", "--memory-swap", f"{memory_mb}m", "--cpus", str(cpus), "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m",
                   "--mount", f"type=bind,source={view},target=/workspace,readonly", "--workdir", "/workspace",
                   "--env", "HOME=/tmp", "--env", "TMPDIR=/tmp", "--env", "XDG_CACHE_HOME=/tmp/cache",
                   "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", "PYTEST_ADDOPTS=-p no:cacheprovider",
                   "--env", "PATH=/usr/local/bin:/usr/bin:/bin", "--env", "GIT_CONFIG_NOSYSTEM=1",
                   "--env", "GIT_CONFIG_GLOBAL=/dev/null", "--cidfile", str(paths["cid"])]
        for scope in manifest["write_scopes"]:
            host_path = view / PurePosixPath(scope["path"])
            if "," in str(host_path):
                raise WorkspaceError("write scope path containing comma is unsupported by Docker mount syntax")
            target = "/workspace/" + scope["path"]
            command.extend(["--mount", f"type=bind,source={host_path},target={target}"])
        command.extend(["--user", image_user, image, *argv])
        return command

    def execute(self, workspace_id: str, image: str, argv: list[str], max_wall_seconds: int,
                memory_mb: int = 768, cpus: float = 1.0, capture_output: bool = False) -> dict[str, Any]:
        if not argv:
            raise WorkspaceError("worker command is required")
        if isinstance(max_wall_seconds, bool) or not isinstance(max_wall_seconds, int) or max_wall_seconds < 1:
            raise WorkspaceError("wall-clock limit must be a positive integer")
        manifest, paths = self._load(workspace_id)
        if manifest["state"] not in ("ALLOCATED", "CANDIDATE_APPLIED", "IN_REVIEW", "ACTIVE"):
            raise WorkspaceError(f"workspace cannot execute from state {manifest['state']}")
        governor = shutil.which("zerg-gov")
        if not governor:
            raise WorkspaceError("zerg-gov is unavailable; execution fails closed")
        docker_command = self._docker_command(manifest, paths, image, argv, memory_mb, cpus)
        manifest["isolation_level"] = "HARDENED"
        manifest["state"] = "ACTIVE"
        self._write_manifest(paths, manifest)
        supervisor = [governor, "run", "--max-wall-seconds", str(max_wall_seconds), "--report", str(paths["report"])]
        if capture_output:
            supervisor.append("--capture-output")
        supervisor.extend(["--", *docker_command])
        result = subprocess.run(supervisor, capture_output=True, text=True)
        report = {}
        if paths["report"].exists():
            try:
                report = json.loads(paths["report"].read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                report = {"report_error": "invalid resource governor report"}
        if paths["cid"].exists():
            # Always verify/remove the container, including supervisor crashes or
            # missing reports; a non-timeout exit does not prove no orphan remains.
            self._terminate_container(paths)
        manifest["execution"] = {"exit_code": report.get("exit_code", result.returncode), "timed_out": report.get("timed_out", False), "resource_report": str(paths["report"])}
        manifest["state"] = "FROZEN"
        self._write_manifest(paths, manifest)
        audit = self.audit(workspace_id)
        return {"supervisor_exit_code": result.returncode, "resource_report": report, "audit": audit, "stdout": result.stdout[-4000:], "stderr": result.stderr[-4000:]}

    def _terminate_container(self, paths: dict[str, Path]) -> None:
        docker = shutil.which("docker")
        if not docker or not paths["cid"].exists():
            raise WorkspaceError("timed-out container identity unavailable; workspace remains ACTIVE")
        container_id = paths["cid"].read_text(encoding="utf-8").strip()
        if not container_id:
            raise WorkspaceError("empty container ID after timeout; workspace remains ACTIVE")
        info = subprocess.run([docker, "info"], capture_output=True, text=True)
        if info.returncode:
            raise WorkspaceError("Docker daemon unavailable during timeout cleanup; workspace remains ACTIVE")
        inspect = subprocess.run(
            [docker, "inspect", "--format", "{{.State.Running}}", container_id],
            capture_output=True, text=True,
        )
        if inspect.returncode != 0:
            if not _docker_container_missing(inspect):
                raise WorkspaceError(
                    "container state could not be verified; workspace remains ACTIVE"
                )
            paths["cid"].unlink(missing_ok=True)
            return
        if inspect.stdout.strip().lower() == "true":
            subprocess.run([docker, "kill", container_id], capture_output=True, text=True)
        removal = subprocess.run(
            [docker, "rm", "-f", container_id], capture_output=True, text=True
        )
        if removal.returncode != 0 and not _docker_container_missing(removal):
            raise WorkspaceError(
                "container removal could not be verified; workspace remains ACTIVE"
            )
        verify = subprocess.run(
            [docker, "inspect", "--format", "{{.State.Running}}", container_id],
            capture_output=True, text=True,
        )
        if verify.returncode == 0:
            raise WorkspaceError(
                "container still exists after cleanup; workspace remains ACTIVE"
            )
        if not _docker_container_missing(verify):
            raise WorkspaceError(
                "container absence could not be verified; workspace remains ACTIVE"
            )
        paths["cid"].unlink(missing_ok=True)

    def recover(self, workspace_id: str) -> dict[str, Any]:
        manifest, paths = self._load(workspace_id)
        if manifest["state"] != "ACTIVE":
            raise WorkspaceError(f"workspace recovery requires ACTIVE state, got {manifest['state']}")
        self._terminate_container(paths)
        manifest["state"] = "FROZEN"
        manifest["recovered_at"] = utc_now()
        self._write_manifest(paths, manifest)
        return self.audit(workspace_id)

    def audit(self, workspace_id: str) -> dict[str, Any]:
        manifest, paths = self._load(workspace_id)
        if manifest["state"] == "ACTIVE":
            raise WorkspaceError("cannot audit while a worker may still be running; recover and terminate the container first")
        try:
            baseline = json.loads(paths["baseline"].read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise WorkspaceError(f"workspace baseline unavailable: {exc}") from exc
        current = _snapshot(paths["view"])
        changed = sorted(path for path in set(baseline) | set(current) if baseline.get(path) != current.get(path))
        forbidden = manifest["forbidden_paths"]
        out_of_scope = [path for path in changed if not _path_in_write_scope(path, manifest["write_scopes"]) or _is_forbidden(path, forbidden)]
        symlinks = [path for path, digest in current.items() if digest.startswith("SYMLINK:")]
        scope_pass = not out_of_scope and not symlinks
        if scope_pass:
            _safe_copy_back(paths["view"], paths["source"], changed)
            untracked = run_git(["ls-files", "--others", "--exclude-standard", "-z"], paths["source"]).stdout
            new_files = [p for p in untracked.split("\0") if p]
            if new_files:
                run_git(["add", "-N", "--", *new_files], paths["source"])
            patch_result = subprocess.run(
                ["git", "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
                 "diff", "--binary", "--no-ext-diff", "--no-textconv", manifest["base_commit"]],
                cwd=paths["source"], capture_output=True, env=_git_environment(),
            )
            if patch_result.returncode:
                raise WorkspaceError(f"git patch export failed: {patch_result.stderr.decode(errors='replace')}")
            patch = patch_result.stdout
            paths["patch"].write_bytes(patch)
            patch_hash = hashlib.sha256(patch).hexdigest()
            manifest["state"] = "IN_REVIEW"
        else:
            patch_hash = None
            manifest["state"] = "REJECTED"
        manifest["audit"] = {"scope_result": "PASS" if scope_pass else "FAIL", "changed_paths": changed, "out_of_scope_paths": out_of_scope, "symlink_paths": symlinks, "patch_sha256": patch_hash, "audited_at": utc_now()}
        self._write_manifest(paths, manifest)
        return manifest["audit"]

    def inspect(self, workspace_id: str) -> dict[str, Any]:
        return self._load(workspace_id)[0]

    def dispose(self, workspace_id: str) -> None:
        manifest, paths = self._load(workspace_id)
        if manifest["state"] == "ACTIVE":
            raise WorkspaceError("active workspaces cannot be disposed")
        shutil.rmtree(paths["root"])
