# Gmail Backupper 1.3.3 — draft

Not published. The stable release is v1.3.2.

## Changes (#46)

- Compact, scrollable exclusion-rule summaries with prominent enabled/disabled status, field/operator/pattern and case sensitivity.
- Consistent checkbox layout, primary edit/save, secondary toggle/cancel, destructive remove with confirmation; shared keyboard-accessible native dialogs.
- Test without saving retains the complete draft and sample and reports match, no-match or error in a dialog. The server-rendered fallback also retains valid submitted inputs. No rule or sync-state changes during preview.
- All field and operator option labels and feedback in English, Italian, Spanish and French. Storage, authentication and schedule dropdown keys are covered by explicit translation checks and rendered tests.
- Increase the per-account limit from 32 to 128, including editing/toggling/removing indexes 100–127. Retain the existing regex timeout, aggregate-input and request bounds. Existing acquisition and cleanup semantics and archived EML are unchanged.
- Snapshot schema remains 1, with compatibility for 1.3.0, 1.3.1 and 1.3.2. Verify backup/restore of 128 rules. Previous versions do not support the higher rule count; no in-place downgrade.

## Upgrade

After publication, pin the verified 1.3.3 tag or digest for both app and worker. Finish active jobs, pause schedules, take a coherent independent state/archive backup, preserve mounts and settings, and verify health, login, rules and synchronization. Keep Gmail cleanup disabled until the archive and recovery plan are verified. Preserve the verified pre-upgrade snapshot for recovery in an isolated fresh instance.

## Release boundary

This draft does not certify the image or any risk exceptions. Required: ordinary CI, exact isolated build, fresh Trivy/SBOM, corresponding source/notice and native inventory review, explicit candidate-specific approval, protected merge, v1.3.3 application and distribution releases, updated Docker Hub Overview and verified immutable registry push. Do not inherit previous approval.
