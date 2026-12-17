# Workspace Lifecycle

Validate contract and identity; allocate isolated workspace from known base commit; apply runtime-enforced filesystem/process/network/secret policy; record baseline; execute and capture outcomes; freeze on return/cancel/expiry; generate patch and changed-file manifest; inspect scope and secret exposure; test; review; preserve snapshot and disposition.

A Git worktree is not a sandbox. Rollback is explicit and auditable. Deleting a workspace does not reverse external side effects.