# Zerg Safe Workspaces Runtime

Local workspace provisioning, filtered source views, Docker execution, and patch-scope auditing.

## Install

Install Safe Workspaces and its commit-pinned contract validator and resource supervisor together:

```bash
python -m pip install .
```

The dependency revisions are pinned in `pyproject.toml` to exact Git commits.

## Create a workspace

The source repository must be a clean Git working tree. Hive and workspace state are stored outside the source repository. The manager creates a separate local clone and a filtered worker view containing only declared read/write scopes. The view excludes .git and forbidden paths.

```bash
zerg-ws create --repo /path/to/repository --contract task.json
```

## Execute in Docker

Docker Engine/Desktop must be available. The image must already exist locally, be pinned by digest, and declare a non-root USER. Automatic image pulls are disabled.

```bash
zerg-ws exec --ws WORKSPACE_UUID --image python:3.11@sha256:REPLACE_WITH_VERIFIED_DIGEST --max-wall-seconds 300 --memory-mb 768 --cpus 1 -- python -m pytest -q
```

The container uses network none, a read-only root filesystem, dropped capabilities, no-new-privileges, a PID ceiling, CPU/memory cgroup limits, and a read-only workspace mount with only declared write scopes mounted read-write. The host process is supervised by zerg-gov. On timeout, the recorded container ID is explicitly terminated and checked before the workspace can be audited.

## Audit and export

```bash
zerg-ws diff --ws WORKSPACE_UUID
zerg-ws inspect --ws WORKSPACE_UUID
zerg-ws recover --ws WORKSPACE_UUID
```

A passing audit exports a binary-capable Git patch and records its SHA-256 digest. Manager state is validated against the packaged Draft 2020-12 workspace-manifest schema. Out-of-scope changes, forbidden-path creation, filesystem symlinks, and tracked Git-index symlinks overlapping declared scopes reject the workspace. The source repository is never modified; the patch is retained in the workspace state directory for separate review.

## Platform and enforcement limits

This runtime currently implements Docker-based execution, which can run through Docker Desktop on Windows or Docker Engine on Linux/macOS. Docker must be configured and available on the host. Unit and mocked-policy tests now run on Linux and Windows with Python 3.11–3.13; this does not mean a live Docker daemon is provisioned or adversarial container escape is tested in hosted CI. There is no native Windows AppContainer or Linux Landlock/bubblewrap backend in this release. If Docker or zerg-gov is missing, execution fails closed. Network allowlists are not supported; only deny-all is accepted.

Execution now verifies and removes any recorded container after the supervisor exits, even when the supervisor report is missing or malformed. If Docker state or container absence cannot be confirmed, the workspace remains ACTIVE and retains its container ID for recovery. The Linux/Windows Python 3.11–3.13 unit matrix passed [run #53089984163](https://github.com/HuffmanMainNode/ZERG-SAFE-WORKSPACES/actions/runs/53089984163). The suite tests provisioning, filtering, patch export, scope rejection, recovery logic, generated Docker policy, and orphan cleanup after supervisor failure using mocks. Docker execution has not been exercised against a live Docker daemon in hosted CI. Do not treat a passing unit suite as proof of a host/container escape test.
