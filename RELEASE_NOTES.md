# Gmail Backupper 1.1.2

- Separate dependency installation from runtime; remove pip and ensurepip from the final filesystem.
- Pin the reviewed Python runtime dependency versions and Debian/Python base identity; apply available Debian stable updates during build.
- Add source/image security validation, complete regression tests on the designated build host, SBOM, runtime evidence and explicit, expiring per-record risk decisions. Keep raw Trivy reports unchanged. See [security/RELEASE-GATE.md](security/RELEASE-GATE.md).
- No application logic, authentication, backup format or persistent-state changes. The LOW healthcheck configuration finding remains covered by the explicit web Compose healthcheck. The remaining HIGH/UNKNOWN Debian findings are not all fixed; the reviewed conditional risk policy expires 2026-12-31 at 12:20 UTC.

## Upgrade

Use this version only after the actual image security gate and release publication have been verified. Finish active jobs, pause schedules, take consistent state/archive backups, preserve the current stack, mounts and environment, rebuild/use the verified image for both services and check health, MFA, storage and archive integrity. Do not remove persistent volumes. Retain the previous verified image/tag for rollback; see README. No Docker Hub image is advertised until its public digest and anonymous pull are verified.
