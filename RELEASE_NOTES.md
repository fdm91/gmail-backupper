# Gmail Backupper 1.3.0

Release candidate. Previous version-specific risk approvals do not authorize this release. Publish only after the exact image and source pass full regression and fresh Trivy review.

## Changes

- Retry intermittent Gmail message metadata/RAW HTTP 404 reads twice. Reconcile persistent 404s with explicit Gmail history removal evidence; keep verified originals and fail closed on ambiguous or unverified archives (#24).
- Dismiss notifications individually or all for the current mailbox without deleting operational history (#26).
- Optional per-account Gmail Trash cleanup after X days, off by default. Require verified full inventories, local/remote SHA-256, current age/labels and a bounded batch. Commit a permanent local protection marker before remote mutation; forbid deletion of protected copies through the supported app paths, including label and batch cleanup. No direct permanent Gmail deletion (#27).
- Genuine Unicode PST export of each account's complete locally archived verifiable EML set, including protected and remote-absent messages. Export jobs are account-scoped, contain original MIME and Gmail metadata, split large archives and verify every message independently before making authenticated expiring downloads available (#19).
- PST Builder 1.3.0, MimeKit 4.17.0, PKCS and self-contained .NET 10.0.15; pinned SDK, exact NuGet lock and fail-closed audit. Independent libpff readback passed for small and multi-part synthetic exports (80 messages, 80 native attachments, two parts); classic Outlook acceptance confirmed. Final candidate-specific regression and security/distribution review still required.
- Retains account schedules, label policies, OAuth renewal/client rotation, MFA, EML downloads, verified restore and multilingual UI. Genuine Gmail Pub/Sub push remains outside scope (#20).

## Upgrade and rollback

Use the verified immutable image `docker.io/fdm91/gmail-backupper:1.3.0` for both services only after publication. Complete jobs, pause schedules, take consistent independent backups of state and every archive, and preserve stack, mounts and environment. Verify health, login/MFA, archived-message downloads, integrity, incremental synchronization, PST export and independent restore before enabling schedules or cleanup. Keep cleanup disabled until the safety checks and recovery plan are validated. After any permanent cleanup protection exists, older images are not valid rollbacks. Preserve all protected EMLs and their matching current state, including any created after an earlier backup; never restore a stale state alone or remove volumes.

PST export writes into private state, requires capacity for all files and blocks other worker jobs until completion. Download all split parts within 24 hours. See README and security/PST-DEPENDENCIES.md.

## Release gate

Require the exact candidate's fresh Trivy, locked dependency/runtime inventory and byte-level provenance review, all applicable corresponding sources and notices, and explicit version-specific approval. After protected merge, publish and verify the GitHub v1.3.0 release as Latest and matching distribution release before Docker Hub Overview or registry push. Verify the pushed exact immutable image and public pull before promoting latest. No production deployment is part of publication.
