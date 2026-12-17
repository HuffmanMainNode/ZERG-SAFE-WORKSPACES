# Zerg Safe Workspaces

**Isolation and change-control architecture for parallel AI software development.**  
Role: prevent concurrent workers from corrupting shared project state or exceeding authorized file and process boundaries.

## Problem

Multiple workers writing into one unrestricted working tree can overwrite changes, create non-reproducible conflicts, leak secrets, or execute unsafe commands. Safe Workspaces defines allocation, isolation, patch review, snapshots, and rollback metadata.

## Workspace lifecycle

1. Validate worker identity and task contract.
2. Resolve repository, branch, base commit, and allowed path set.
3. Allocate isolated workspace or explicitly owned shared region.
4. Apply OS/runtime permissions and secret policy.
5. Record baseline tree and environment metadata.
6. Execute authorized work and capture tool outcomes.
7. Freeze workspace on return, cancellation, lease expiry, or failure.
8. Generate patch, changed-file manifest, and artifact digests.
9. Inspect scope, secrets, dependencies, and generated files.
10. Run required tests and independent review.
11. Integrate through an explicit gate or preserve for rejection/rollback.
12. Record snapshot and disposition.

## Isolation levels

- **Level 0: logical separation only.** Separate task directories; no strong security claim.
- **Level 1: version-control separation.** Git worktrees/branches with ownership and patch gates.
- **Level 2: process isolation.** OS user, container, or sandbox with filesystem and process controls.
- **Level 3: hardened isolation.** Restricted network, scoped mounts/secrets, syscall policy, resource ceilings, and monitored egress.

A Git worktree is not a sandbox. It does not restrict process execution, network access, secrets, or the host filesystem.

## Required controls

- Canonicalize paths and reject traversal/symlink escapes.
- Enforce protected paths outside model discretion.
- Prevent concurrent conflicting writes or require explicit merge policy.
- Keep credentials outside worker-visible workspace unless narrowly required.
- Inspect patches for secrets and unexpected file scope.
- Pin dependency and tool versions where feasible.
- Capture baseline and resulting commit/tree references.
- Treat deletion of a workspace as insufficient rollback for external side effects.

## Integration policy

Worker output is a candidate patch. Integration requires scope validation, required tests, dependency review, and human approval when configured by risk policy. Failed or rejected patches remain traceable without contaminating accepted state.

## Interfaces

Workspace adapters should expose allocate, inspect, snapshot, freeze, export_patch, validate_scope, rollback_workspace, and dispose operations, with explicit capability declarations and error states.

## Threat model

Threats include prompt-injected shell commands, malicious dependencies, path traversal, symlink escape, secret exfiltration, concurrent write collisions, destructive cleanup, and host resource abuse.

## Current status

Architecture and policy requirements. No hardened sandbox or production isolation adapter is claimed. Git worktree support alone must never be described as secure process isolation.
## Machine-readable workspace assets

- [Workspace manifest schema](schemas/workspace-manifest.schema.json).
- [Patch review schema](schemas/patch-review.schema.json).
- [Workspace manifest example](examples/workspace-manifest.example.json).
- [Patch review example](examples/patch-review.example.json).
- [Architecture](docs/ARCHITECTURE.md), [repository descriptor](zerg-repository.json), [agent contract](AGENTS.md), and [LLM index](llms.txt).
