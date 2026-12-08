# Gmail Backupper 1.3.2 — draft

Not published. The stable release is v1.3.1.

## Changes

- #43: conservatively reconcile persistent uncatalogued Gmail message-read 404 references. Only record an acquisition gap if independent remote absence checks succeed and neither local archive object exists. Continue synchronization with warnings, retain the gap in the catalog, and block automatic Gmail cleanup while gaps remain. Preserve existing fail-closed handling for damaged/ambiguous expected copies.
- #41: manual update check in the sidebar under Security; numeric stable compatible Docker Hub versions, cached bounded HTTPS requests, no automatic pulls or restarts.
- #42: per-account acquisition exclusions on sender, subject and textual body, starts/ends/contains/equals/wildcard/regex, case sensitivity, editable rules and sample preview. Rules are OR-combined, state-backed and backed up. Rule changes require FULL reassessment; existing EML and protections are preserved. Body checks may retrieve RAW without persisting it. Incomplete evaluation never silently excludes mail.
- Mandatory LanguagePolicy.md and explicit translations in English, Italian, Spanish and French; historical run detail localization and CI catalog/key checks.
- Snapshot schema remains unchanged; versions 1.3.0 and 1.3.1 remain supported. Runtime wheel versions and hash lock are unchanged.

## Upgrade

After publication, use the verified 1.3.2 tag or digest for both app and worker. Finish active jobs, pause schedules, take a coherent independent state/archive backup, preserve mounts and settings, and verify health, login and an incremental synchronization. Keep Gmail cleanup disabled until the archive and recovery plan are verified. No in-place downgrade of protected state.

## Release boundary

This draft does not certify the image or any risk exceptions. Required: ordinary CI, exact isolated build, fresh Trivy/SBOM, corresponding source/notice and native inventory review, explicit candidate-specific approval, protected merge, v1.3.2 application and distribution releases, updated Docker Hub Overview and verified immutable registry push. Do not inherit previous approval.
