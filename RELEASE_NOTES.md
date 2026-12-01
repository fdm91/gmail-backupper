# Gmail Backupper 1.1.0

- Optional host-directory archive mount: `GB_ARCHIVE_PATH` and `compose.local.yaml`, shared by web and worker. Missing host directories are rejected; the existing named volume remains the default. The state volume is unchanged.
- English, Spanish, French and Italian, including onboarding, account management, progress, authentication and administrator security. Original message contents, Gmail labels and provider diagnostic details are retained unchanged.
- Optional administrator MFA (RFC 6238 TOTP), QR code generated locally, single-use hashed recovery codes, replay protection, durable factor rate limiting, expiring login challenges, revocable sessions and an explicit local recovery command. Enrollment is available after onboarding, on the configured HTTPS or loopback origin. Existing administrators sign in again after upgrade; MFA is never enabled automatically.
- Complete equivalent English and Italian installation guides in README; network, backend, Compose and OAuth preparation before deployment.

## Upgrade

Wait for running/queued jobs, pause schedules and back up the private state and all archives. Keep the same Compose project, state and archive mounts unless performing a separate verified migration. Rebuild both services from `v1.1.0`, sign in again, verify the selected accounts and archive integrity, then restore schedules. Do not mount an empty host directory over an existing populated archive. See README for the full procedure and MFA-aware rollback precautions.

Automated tests cover TOTP interoperability vectors, challenge expiry, replay, recovery, authorization isolation, localization and existing backup workflows; a real browser/authenticator and provider-specific tests remain recommended. Source release; no Docker Hub publication is implied. Legacy import remains separate; managed automatic Gmail deletion is still disabled.
