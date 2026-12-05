# Gmail Backupper 1.3.1

> Development candidate — not approved for publication. Previous version-specific risk approvals do not authorize this release.

## Changes in progress

- Explicit schema-1 snapshot compatibility with 1.3.0; unknown formats and incompatible catalogs remain fail-closed (#31). Actual old-image recovery acceptance remains mandatory.
- Extend the exact-candidate gate and required DR evidence to 1.3.1; no automatic transfer of risk exceptions (#38).
- Canonical managed runtime lock namespace and read-only label view (#32, partial; crash-consistency work pending).
- Explicit shared account defaults without inherited DR state (#34, partial).
- Remove obsolete PST entry points and correct UI/documentation version wording (#39, partial).
- Conservative Gmail presence attestation and positive-only uncertain INSERT reconciliation (#33, pending validation).
- Backup destination write/readback probe and trusted receipt reconciliation without remote overwrite (#35, pending validation).
- Durable archive mutation intents and conservative crash recovery (#32, pending validation).
- Further corrections are tracked in #32–#39; this draft does not claim their completion.

## Upgrade and rollback

Use the verified immutable image `docker.io/fdm91/gmail-backupper:1.3.1` for both services only after publication. Complete jobs, pause schedules, take consistent independent backups of state and every archive, and preserve stack, mounts and environment. Verify health, login/MFA, archived-message downloads, integrity, incremental synchronization, instance backup and independent disaster recovery before enabling schedules or cleanup. Keep cleanup disabled until the safety checks and recovery plan are validated. After any permanent cleanup protection exists, older images are not valid rollbacks. Preserve all protected EMLs and their matching current state, including any created after an earlier backup; never restore a stale state alone or remove volumes.


## Release gate

Require the exact candidate's fresh Trivy, locked dependency/runtime inventory and byte-level provenance review, all applicable corresponding sources and notices, and explicit version-specific approval. After protected merge, publish and verify the GitHub v1.3.1 release as Latest and matching distribution release before Docker Hub Overview or registry push. Verify the pushed exact immutable image and public pull before promoting latest. No production deployment is part of publication.
