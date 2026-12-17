# Safe Workspaces Architecture

## Purpose
Give each worker a bounded execution area and keep unreviewed changes separate from accepted project state.

## Components
Workspace allocator; repository/base-commit resolver; path policy engine; OS/runtime sandbox adapter; secret broker; snapshot manager; patch exporter; scope validator; dependency scanner; review gate; rollback/disposal controller.

## Workspace lifecycle
Allocate -> record baseline -> enforce controls -> execute -> freeze -> export patch -> validate changed paths -> inspect secrets/dependencies -> test/review -> integrate or reject -> preserve snapshot -> dispose.

## Isolation levels
Logical directory separation, Git worktree separation, process/container isolation, and hardened isolation with network and syscall restrictions. A worktree is version-control separation only, not a security sandbox.

## Required checks
Path traversal, symlink escape, protected-file modification, overlapping writes, secret leakage, malicious dependency scripts, network egress, resource abuse, and external side effects.

## Rollback
Workspace rollback does not reverse external effects such as network requests, published releases, database changes, or messages. Such effects require separate compensating actions and audit records.

## Status
Architecture and policy requirements. No hardened sandbox implementation is claimed.