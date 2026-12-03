# Gmail Backupper 1.3.0

> Draft: the PST feature is withdrawn; portable instance backup/restore is under development (#30). Not approved for publication.

Release candidate. Previous version-specific risk approvals do not authorize this release. Publish only after the exact image and source pass full regression and fresh Trivy review.

## Changes

- Retry intermittent Gmail message metadata/RAW HTTP 404 reads twice. Reconcile persistent 404s with explicit Gmail history removal evidence; keep verified originals and fail closed on ambiguous or unverified archives (#24).
- Dismiss notifications individually or all for the current mailbox without deleting operational history (#26).
- Optional per-account Gmail Trash cleanup after X days, off by default. Require verified full inventories, local/remote SHA-256, current age/labels and a bounded batch. Commit a permanent local protection marker before remote mutation; forbid deletion of protected copies through the supported app paths, including label and batch cleanup. No direct permanent Gmail deletion (#27).
- Retains account schedules, label policies, OAuth renewal/client rotation, MFA, EML downloads, verified restore and multilingual UI. Genuine Gmail Pub/Sub push remains outside scope (#20).

## Upgrade and rollback

Use the verified immutable image `docker.io/fdm91/gmail-backupper:1.3.0` for both services only after publication. Complete jobs, pause schedules, take consistent independent backups of state and every archive, and preserve stack, mounts and environment. Verify health, login/MFA, archived-message downloads, integrity, incremental synchronization, instance backup and independent disaster recovery before enabling schedules or cleanup. Keep cleanup disabled until the safety checks and recovery plan are validated. After any permanent cleanup protection exists, older images are not valid rollbacks. Preserve all protected EMLs and their matching current state, including any created after an earlier backup; never restore a stale state alone or remove volumes.


## Release gate

Require the exact candidate's fresh Trivy, locked dependency/runtime inventory and byte-level provenance review, all applicable corresponding sources and notices, and explicit version-specific approval. After protected merge, publish and verify the GitHub v1.3.0 release as Latest and matching distribution release before Docker Hub Overview or registry push. Verify the pushed exact immutable image and public pull before promoting latest. No production deployment is part of publication.
