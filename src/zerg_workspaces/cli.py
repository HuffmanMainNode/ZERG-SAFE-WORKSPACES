"""CLI for workspace allocation, Docker execution, and diff auditing."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .manager import WorkspaceError, WorkspaceManager


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="zerg-ws")
    sub = root.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="create a clean, filtered workspace snapshot")
    create.add_argument("--repo", type=Path, required=True)
    create.add_argument("--contract", type=Path, required=True)
    create.add_argument("--state-dir", type=Path, default=Path.home() / ".zerg" / "workspaces")
    for name in ("inspect", "diff", "dispose"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--ws", required=True)
        cmd.add_argument("--state-dir", type=Path, default=Path.home() / ".zerg" / "workspaces")
    apply = sub.add_parser("apply", help="apply a candidate patch to a clean verification workspace")
    apply.add_argument("--ws", required=True)
    apply.add_argument("--state-dir", type=Path, default=Path.home() / ".zerg" / "workspaces")
    apply.add_argument("--patch", type=Path, required=True)
    apply.add_argument("--sha256", required=True)
    apply.add_argument("--allowed-write-path", action="append", required=True)
    recover = sub.add_parser("recover", help="terminate an orphaned container and audit the workspace")
    recover.add_argument("--ws", required=True)
    recover.add_argument("--state-dir", type=Path, default=Path.home() / ".zerg" / "workspaces")
    execute = sub.add_parser("exec", help="execute inside a digest-pinned, network-isolated Docker container")
    execute.add_argument("--ws", required=True)
    execute.add_argument("--state-dir", type=Path, default=Path.home() / ".zerg" / "workspaces")
    execute.add_argument("--image", required=True)
    execute.add_argument("--max-wall-seconds", type=int, required=True)
    execute.add_argument("--memory-mb", type=int, default=768)
    execute.add_argument("--cpus", type=float, default=1.0)
    execute.add_argument("--capture-output", action="store_true")
    execute.add_argument("command_argv", nargs=argparse.REMAINDER)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    manager = WorkspaceManager(args.state_dir)
    try:
        if args.command == "create":
            result = manager.create(args.repo, args.contract)
        elif args.command == "inspect":
            result = manager.inspect(args.ws)
        elif args.command == "diff":
            result = manager.audit(args.ws)
        elif args.command == "dispose":
            manager.dispose(args.ws); result = {"disposed": True}
        elif args.command == "recover":
            result = manager.recover(args.ws)
        elif args.command == "apply":
            result = manager.apply_patch(args.ws, args.patch, args.sha256, args.allowed_write_path)
        else:
            command = args.command_argv[1:] if args.command_argv and args.command_argv[0] == "--" else args.command_argv
            result = manager.execute(args.ws, args.image, command, args.max_wall_seconds, args.memory_mb, args.cpus, args.capture_output)
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        if args.command == "diff" and result.get("scope_result") == "FAIL":
            return 3
        return 0
    except (WorkspaceError, OSError, json.JSONDecodeError) as exc:
        print(f"REJECT: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
