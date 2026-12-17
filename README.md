# Zerg Safe Workspaces

Isolation and change-control boundaries for parallel AI development.

Workers should not share unrestricted write access to one working tree by default. This project defines per-worker Git worktrees or isolated directories, explicit file ownership, protected paths, patch export/review, snapshots, rollback metadata, command-policy integration, secret redaction, dependency inspection, and runtime isolation interfaces.

**Security boundary:** a Git worktree is not a sandbox. It does not restrict processes, network access, secrets, or the host filesystem. Strong isolation requires enforceable OS-level controls such as a sandbox, container, or VM.

## Lifecycle

Validate contract and identity; allocate a workspace from a known commit; apply runtime-enforced permissions; record baseline; execute and capture outcomes; freeze on return/cancel/expiry; generate patch and changed-file manifest; inspect scope and secrets; test; review; preserve snapshot and disposition.

Rollback must be explicit and auditable. Deleting a worktree does not reverse external side effects.

**Status:** architecture and policy requirements. No hardened sandbox is claimed.