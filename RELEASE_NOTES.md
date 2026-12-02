# Gmail Backupper 1.2.0

Release candidate; source/image publication must follow the verified security procedure. The 1.1.2 exception policy cannot approve this release.

## Changes

- Docker Hub-first deployment with four complete image-only Compose variants for Docker volumes, existing host directories, NFS, SFTP and S3-compatible storage.
- Independent per-account daily, hourly, weekly, monthly and near-real-time minute-polling schedules.
- Explicit label exclusion review and optional, confirmed removal of the reviewed local copies; no Gmail deletion.
- Account-local recent failed operations in a top-right notification panel.
- Renew Google consent, or replace both OAuth Web client credentials for the existing Gmail account. The application verifies account identity and offline access, then atomically selects a new private credential generation. No archive or history reset.
- Updated multilingual UI, documentation and regression coverage.
- Security candidate refresh: cryptography 51.0.0 and Paramiko 5.0.1. Verify the actual embedded OpenSSL runtime and fresh findings before approval. SFTP requires modern SSH algorithms; SHA-1-only legacy servers are no longer supported.

Native PST export and genuine Gmail Pub/Sub push remain open work (#19 and #20); minute polling is not push.

## Upgrade and rollback

Use the verified immutable image `docker.io/fdm91/gmail-backupper:1.2.0` for both services only after publication. Finish active/queued jobs, pause schedules, take consistent backups of the entire private state and all archives, preserve stack name, environment, mount mappings and the previous image. Verify health, login/MFA, archived-message downloads, integrity, incremental synchronization and an independent restore before re-enabling schedules. If rolling back after changes to account settings or local deletions, assess state and archive consistency; restoring only the older image cannot recover deleted messages. Never remove persistent volumes as part of an upgrade.

The full validation on media-server, actual security review, public corresponding-source/notice materials and registry manifest/config/layer verification must be completed before the release is published. Do not treat GitHub policy-regression CI as a Trivy pass. See README and security/RELEASE-GATE.md.
