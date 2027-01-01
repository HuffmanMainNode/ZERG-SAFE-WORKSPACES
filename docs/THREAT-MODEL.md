# Safe Workspace Threat Model

## Protected assets

- Host filesystem outside the isolated worker view.
- Host credentials, home directories, process environment, and Docker configuration.
- Source repository state and manager-owned Git metadata.
- Files outside the Task Contract's allowed write scopes.
- Network destinations when the contract requires deny-all.

## Adversary

A worker process may be buggy, compromised, prompt-injected, or intentionally hostile. It may attempt path traversal, symlink creation, writes outside declared paths, secret discovery, network access, process spawning, or runaway resource use.

## Enforced controls

- Worker view is a filtered copy and contains no .git directory.
- The source repository is never mounted into the worker.
- Root container filesystem and worker view are read-only.
- Only declared write scopes receive writable bind mounts.
- Docker network is disabled; host credentials are not passed into the container.
- Image must be locally available, digest-pinned, and non-root.
- Capabilities are dropped; no-new-privileges is enabled.
- PID, memory, CPU, and wall-clock limits are applied.
- Timeout cleanup kills the recorded container and checks its state.
- Post-execution snapshot audit rejects out-of-scope changes and symlinks.
- Git index mode 120000 entries overlapping declared read/write scopes are rejected before workspace provisioning, including platforms that materialize tracked symlinks as ordinary files.

## Known limitations and residual risk

- Docker daemon, host kernel, and image supply chain remain trusted computing base components.
- Docker is not a defense against a host kernel or daemon vulnerability.
- The current package has not passed adversarial live-container escape testing. Hosted CI validates unit and mocked Docker policy behavior only; it does not launch a live Docker daemon.
- Exact-file write mounts do not support file deletion or rename; directory write scopes are required for those operations.
- Network allowlists are not supported.
- Git submodules and Git LFS are rejected.
- Hostile local administrators can alter manager state and baseline files.
- Native Windows AppContainer and Linux Landlock/bubblewrap backends are not implemented.

A workspace is not considered production-conformant merely because Docker starts. Release requires live adversarial tests for write-boundary escape, secret visibility, network denial, resource termination, and patch integrity.
