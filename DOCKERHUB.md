# Gmail Backupper

> Draft Overview for 1.3.3 — do not publish on Docker Hub until the exact release and distribution materials have been verified. The published stable version remains 1.3.2.

Self-hosted, multi-account Gmail backup to verified RFC822/EML archives with a browser interface. No local image build required.

## Installation

This guide targets the **1.3.3** Linux/amd64 image. Deploy only after the release, matching image digest and distribution materials are published and verified. Use the immutable version tag rather than `latest`.

```bash
docker pull docker.io/fdm91/gmail-backupper:1.3.3
```

For Docker Compose, save the following as `compose.yaml` in a dedicated directory. In Portainer, create a stack using the Web editor and paste this file. For an existing installation, keep the same stack/project name, all existing volume and directory mappings, and environment.

```yaml
x-service: &service
  image: ${GB_IMAGE:-docker.io/fdm91/gmail-backupper:1.3.3}
  restart: unless-stopped
  init: true
  read_only: true
  cap_drop: [ALL]
  security_opt:
    - no-new-privileges:true
  tmpfs:
    - /tmp:mode=1777,size=256m
  environment:
    GB_PUBLIC_URL: ${GB_PUBLIC_URL:-}
    GB_PORT: ${GB_PORT:-8766}
    GB_DEFAULT_LANGUAGE: ${GB_DEFAULT_LANGUAGE:-en}
  volumes:
    - state:/data
    - archive:/storage/local
services:
  app:
    <<: *service
    ports:
      - "${GB_BIND:-127.0.0.1}:${GB_PORT:-8766}:8766"
    healthcheck:
      test: [CMD, python, -c, "import urllib.request,urllib.parse; from gmail_archive.setup import public_origin; host=urllib.parse.urlsplit(public_origin()).netloc; urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8766/healthz',headers={'Host':host}),timeout=5).read()"]
      interval: 30s
      timeout: 10s
      retries: 3
  worker:
    <<: *service
    command: [python, -m, gmail_archive.runtime, worker]
    stop_grace_period: 2m
volumes:
  state:
  archive:
```

For the other storage layouts, choose the complete matching file and variables in the [installation guide for v1.3.3](https://github.com/fdm91github/gmail-backupper/blob/v1.3.3/README.md):

- [Existing host directory](https://github.com/fdm91github/gmail-backupper/blob/v1.3.3/compose.dockerhub.local.yaml) — set GB_ARCHIVE_PATH to the dedicated existing directory.
- [NFS/NAS](https://github.com/fdm91github/gmail-backupper/blob/v1.3.3/compose.dockerhub.nfs.yaml) — set GB_NFS_SERVER and GB_NFS_EXPORT.
- [Combined host directory and NFS](https://github.com/fdm91github/gmail-backupper/blob/v1.3.3/compose.dockerhub.local-nfs.yaml).
- SFTP and S3 use the base Compose; configure storage and private credentials in the protected setup wizard.

The default bind is loopback. Use a trusted SSH tunnel or an HTTPS reverse proxy with the correct GB_PUBLIC_URL; do not expose the HTTP listener publicly.

Create a Google OAuth **Web application**, enable Gmail API and register the exact redirect URI shown by the setup wizard, e.g. http://localhost:8766/setup/oauth/callback through the configured SSH tunnel or a trusted HTTPS origin. Obtain the private first-run bootstrap code locally from the app container (`docker compose exec app cat /data/bootstrap-token`). Do not share that code, OAuth tokens or client secrets.

## Features

- Independent account archives, label filters, OAuth authorizations and job queues.
- Full and incremental synchronization; hourly, daily, weekly, monthly and near-real-time minute polling.
- Verified original EML, attachments, archive integrity checks, guarded Gmail restore with conservative remote presence verification and explicit local deletion. Never blindly retry an uncertain INSERT.
- Review and optional confirmed local cleanup when excluding a label.
- Renew Google consent or replace the OAuth Web client for an existing account.
- Administrator MFA, multilingual interface and operation failure notifications.

- Dismiss individual/all notifications per account without deleting operation history.
- Retry and reconcile transient Gmail message 404s without masking missing archive data.
- Optional per-account Gmail Trash cleanup after X days, disabled by default. Verified local copies are permanently protected before the remote mutation; never downgrade to an older version after protection exists. Maintain independent state and archive backups.

- Portable multi-account instance backup and fresh-instance recovery (EML and SQLite, no credential export); keep the manifest digest independently and validate restore in a fresh instance. Version 1.3.3 recognizes compatible schema-1 snapshots from 1.3.0, 1.3.1 and 1.3.2. This release requires independent acceptance before publication. Backup destination write/readback and local trusted completion receipts support read-only reconciliation of interrupted publication.

Genuine Gmail Pub/Sub push is not included; minute polling is not push.

## Security and corresponding source

Use the hardened two-service Compose profile (non-root runtime, read-only root filesystem, dropped capabilities, no-new-privileges). Back up the entire private state and each configured archive before upgrades; verify the image digest and the recovery workflow. Do not assume the release is free of vulnerabilities or that a container scan assesses the host.

The corresponding source and third-party open-source license/notice materials for release v1.3.3, together with the version-specific release evidence and limitations, must be published and verified in the distribution release before pushing this image:

https://github.com/fdm91github/gmail-backupper-distribution/releases/tag/v1.3.3

Source repository and documentation: https://github.com/fdm91github/gmail-backupper

No broader license grant or legal certification is implied by publishing this image.

## New in 1.3.3

- Up to 128 exclusion rules per account; compact scrollable rule summaries with clear status, modal editing and removal confirmation, and spaced responsive actions.
- Preview preserves all entered values and shows match, no-match or evaluation error in a localized dialog without saving or changing synchronization state.
- Localized field/operator, storage, authentication and scheduling dropdowns in English, Italian, Spanish and French. The existing regex timeout and aggregate resource limits remain unchanged.
- Keep a verified pre-upgrade snapshot. A 1.3.2 runtime cannot read a policy containing more than 32 rules; do not downgrade in place.

## Introduced in 1.3.2

- Manual stable-version check below Security, linking to Docker Hub when a newer compatible version is available. No automatic upgrade or engine access.
- Per-account synchronization exclusions for sender, subject and text body, with starts/ends/contains/equals, wildcards, regular expressions, optional case sensitivity and sample preview. Rules affect future acquisition, never delete existing mail or archive copies.
- Conservative recovery from stale uncatalogued Gmail references, with persistent acquisition warnings and blocked automatic Gmail cleanup while gaps remain.
- Improved English, Italian, Spanish and French localization and mandatory language policy.
