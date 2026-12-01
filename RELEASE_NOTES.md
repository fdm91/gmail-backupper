# Gmail Backupper 1.1.1

- Replace the vertical language links with a compact native dropdown in the upper right on all screens. The selected language is visible and the menu does not push the page down.
- Scope sidebar navigation styles to the sidebar and use a shared viewport-anchored dark background. Keep login and MFA panels visible on smaller windows.
- Version the stylesheet URL to avoid using a cached 1.1.0 stylesheet. Update both README guides.

## Upgrade

This is a presentation-only patch to 1.1.0. No changes to authentication, data formats, Gmail backup logic or storage. Wait for active/queued jobs, pause schedules, take a consistent state/archive backup and rebuild both services from v1.1.1, preserving the existing Compose project, environment and mounts. Check login, MFA if enabled, language preference, NFS and backup history. Keep v1.1.0 for rollback. See README for the full procedure.
