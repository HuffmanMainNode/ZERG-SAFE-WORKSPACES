# Safe Workspaces Architecture

## Responsibility

Safe Workspaces provisions isolated copies of clean Git repositories, creates a filtered worker-visible source view, runs commands inside a hardened Docker container, and exports candidate patches after a scope audit.

## Workspace layout

Each workspace has a manager-owned state directory containing:
- A separate local Git clone with no remotes or copied credential configuration.
- A filtered worker view without .git metadata.
- A baseline file-content snapshot.
- A manifest, execution report, container ID file, and exported patch.

The source repository must be clean at allocation time. Git submodules and Git LFS filters are rejected in this release. Git commands run with system/global configuration disabled, hooks disabled, LFS smudging skipped, and external diff/text conversion disabled.

## Read and write boundaries

The worker view is assembled from contract-declared read and write paths. Forbidden paths are omitted. The Docker container receives the worker view as a read-only bind mount. Each declared write scope is mounted separately as writable. Exact-file write scopes are mounted as files; directory scopes allow changes below that directory.

The post-execution audit compares a baseline content snapshot with the worker view. It rejects changes outside write scopes, forbidden-path changes, and symlinks. Only changed, allowed paths are copied into the manager-owned clone to produce a Git patch. The original repository is never modified.

## Candidate patch application

A verifier can provision a separate workspace from the original clean repository, apply a candidate patch only after checking its SHA-256 digest, verify that every changed path is authorized by the originating Task Contract, and rebuild the filtered view from the patched clone. The verifier workspace can declare zero write scopes so test commands run against a read-only candidate tree. Captured execution records stdout and stderr digests through ZERG-RESOURCE-GOVERNOR.

## Docker execution policy

Execution requires:
- An already-local image pinned by sha256 digest.
- A non-root image USER.
- No image pulls.
- Network disabled.
- Read-only container root filesystem.
- All Linux capabilities dropped.
- no-new-privileges.
- PID, memory, and CPU cgroup limits.
- A temporary filesystem for /tmp.
- A read-only worker-view mount plus explicit writable scope mounts.
- Host-side wall-clock supervision through ZERG-RESOURCE-GOVERNOR.

The worker receives no host environment variables or host home-directory mounts. The Docker socket is not mounted into the worker container.

## Timeout and crash recovery

The Docker container ID is written to a manager-owned file. If the supervisor reports a wall-clock timeout, the manager kills and removes the container, verifies it is no longer running, then freezes and audits the workspace. If the host process crashes, zerg-ws recover performs the same container termination check before auditing.

## Limitations

Only Docker execution is implemented. There is no native Windows AppContainer, Windows Sandbox, Linux Landlock, or bubblewrap backend. Only deny-all network policy is supported. Docker execution has not yet been tested against a live daemon in CI. Git submodules and Git LFS are rejected. The manifest and baseline files are locally managed, not cryptographically sealed against a hostile host administrator.
