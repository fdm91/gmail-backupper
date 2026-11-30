# Gmail Backupper

Self-hosted Gmail backup for personal use. Keep complete RFC 822 messages and attachments in storage that you control, browse them in a private web interface and recover mail that is no longer on Gmail.

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor%20on%20GitHub-%E2%9D%A4-ea4aaa?style=flat-square&logo=github)](https://github.com/sponsors/fdm91github)

**Status: development snapshot `0.1.0.dev2`.** The portable setup and storage adapters are implemented and covered by local regression tests. Docker/Portainer and live Google, NFS, SFTP and S3 validation are still release gates. There is no supported stable release or published registry image yet. Use a disposable Gmail test account and a new archive, not your only copy of important mail.

## Quick start (Docker Compose)

Requirements: Docker Engine with Docker Compose v2, internet access to Google and a supported storage destination. The container runs as UID/GID `10001`, without root privileges or access to the Docker socket. Use a 64-bit Linux Docker host with sufficient space and memory for complete EML messages (up to 150 MiB per EML).

```bash
git clone https://github.com/fdm91github/gmail-backupper.git
cd gmail-backupper
docker compose up -d --build
```

Open **http://localhost:8766** on the Docker host. By default the web port is bound only to loopback. On a remote host use an SSH tunnel, then open the same URL on your computer:

```bash
ssh -L 8766:127.0.0.1:8766 user@docker-host
```

Retrieve the randomly generated, one-time setup code (only needed before the initial setup):

```bash
docker compose exec app cat /data/bootstrap-token
```

Enter it in the browser. Do not share the code. There is no default password or required `.env`/JSON edit for the default deployment. The worker waits until setup succeeds. The `state` and `archive` Docker volumes persist independently of container restarts.

### Portainer

Use a Docker Standalone environment. Under **Stacks -> Add stack -> Git repository**, enter:

| Field | Value |
| --- | --- |
| Repository URL | `https://github.com/fdm91github/gmail-backupper.git` |
| Repository reference | `refs/heads/main` (development testing only) |
| Compose path | `compose.yaml` |

Deploy the stack where build-from-Git is supported. If your Portainer endpoint cannot execute `build:`, build the image on the target Docker host using `docker compose build app worker`, then use `compose.portainer.yaml` instead, with `GB_IMAGE=gmail-backupper:dev`. You can also use a prebuilt image that you control. No GHCR release image is available yet. Do not use a remote build path that Portainer cannot access. Use [Portainer's stack documentation](https://docs.portainer.io/user/docker/stacks/add) and [remote build limitation](https://docs.portainer.io/faqs/known-issues/docker-compose-files-including-build-steps-fail) as needed.

If an earlier development snapshot failed to build with exit code 9 during `groupadd` or `useradd`, retry deployment from the updated `main` branch (or pull the latest Git revision for an existing stack and rebuild). Debian already has a system account named `backup`; the corrected image uses `gmailbackupper` and keeps UID/GID `10001:10001`. Do not delete persistent volumes or change host permissions to resolve this build error. The corrected image still needs live Docker/Portainer validation.

**Connection refused on port 8766 from another computer:** the default Compose configuration intentionally publishes the port on `127.0.0.1` of the Docker host. In the Portainer `app` console, run `python -c "import urllib.request; print(urllib.request.urlopen('http://localhost:8766/healthz', timeout=5).read().decode())"` for the default origin; `setup required` means the app is ready. Reach it via the SSH tunnel above, or configure a trusted HTTPS reverse proxy and set `GB_PUBLIC_URL` to its exact HTTPS origin before setup. Merely changing `GB_BIND` does not permit a LAN IP over plain HTTP: the application validates the request Host and Google Web OAuth requires an HTTPS origin except for loopback. Do not expose the unencrypted setup page or remove the Host validation.

In Portainer, open the **app** container console and run `cat /data/bootstrap-token`. Complete all application configuration in the web interface. For NFS add `compose.nfs.yaml` as an additional Compose file and set its two infrastructure variables (below), or mount the export into both services at `/storage/nfs`.

### First-time Google configuration

Google requires your own OAuth client; the app does not ship a shared client secret or ask for your Gmail password.

1. In [Google Cloud Console](https://console.cloud.google.com/), create/select a project and enable the **Gmail API**.
2. Configure the OAuth consent screen (External for a personal Gmail account); add your account as a test user if the app is in Testing.
3. Create an OAuth client of type **Web application**, and register the exact redirect URI shown by the wizard. For the default setup: `http://localhost:8766/setup/oauth/callback`.
4. In Gmail Backupper, create your administrator password, enter the Gmail address and OAuth client ID/secret, choose storage and scheduling, and authorize on Google. The granted scope is `https://www.googleapis.com/auth/gmail.modify` for backup and restore. The app verifies the authorized account before accepting the token.
5. Choose the labels to synchronize. Spam, Trash and Draft are initially unchecked. Confirm **Verify storage and complete setup** (Italian GUI: *Verifica storage e completa configurazione*). The app checks storage identity and writes, rereads, replaces and removes a random test object. If a test fails, correct the settings in the wizard and retry; no backup job starts until setup is complete.
6. Log in and select **Full Gmail** to start a complete inventory. Automatic daily sync is optional and initially off.

The Google OAuth client setup is an external requirement; see [Google's web-server OAuth guide](https://developers.google.com/identity/protocols/oauth2/web-server). Testing-mode refresh tokens for Gmail scopes can expire after seven days. Use **Impostazioni -> Autorizzazione Google** to reauthorize the same account. Keep the Cloud project's consent/publishing configuration consistent with Google's policies.

## Choose storage in the web interface

| Backend | Configuration in the wizard / Settings | Infrastructure prerequisite |
| --- | --- | --- |
| Local | Relative archive directory (e.g. `gmail-backup`) | Default named Docker volume at `/storage/local` |
| NFS | Relative directory in the mounted export | NFSv4 volume mounted at `/storage/nfs` in both containers |
| SFTP | Host, port, user, remote directory, trusted host-key SHA-256 fingerprint, password or private key/passphrase | Accessible SFTP server supporting OpenSSH `posix-rename` |
| S3 / compatible | HTTPS endpoint (blank for AWS), region, private bucket, dedicated prefix, access key, secret key | Accessible HTTPS endpoint, permission to list/get/put/delete within the chosen prefix |

Use a fresh dedicated directory or prefix. The app creates an instance-specific archive identity marker and refuses to adopt unrelated existing content. It never silently falls back to local disk when a remote backend fails. Use trusted storage accessible only to your backup account; do not share the archive directory with other writers.

**Local host path:** by default Docker manages the archive volume. If you prefer a specific host directory, use a bind mount at `/storage/local` for both services and grant UID/GID `10001` access. Do not mount the entire host filesystem or state volume as archive storage. Select a relative subdirectory in the GUI.

**NFS:** Docker/host must mount the export; the GUI does not run privileged mount commands. Example using the optional NFSv4 override (replace server and export with your NAS values):

```bash
GB_NFS_SERVER=nas.example.net GB_NFS_EXPORT=/export/backup \
  docker compose -f compose.yaml -f compose.nfs.yaml up -d --build
```

Ensure the export permits UID/GID `10001` to create the dedicated directory and files; keep root squash enabled. A NAS outage will not trigger a write to an underlying local directory. With a hard NFS mount, an interrupted operation may wait until the NAS recovers.

**SFTP:** verify the server's SHA-256 host-key fingerprint through a trusted channel (e.g. the NAS administrator or server console), not an unauthenticated first connection. Host key changes are refused. Use a dedicated SFTP account. The server must support atomic POSIX rename; the setup probe tests replacement.

**S3:** the app uses path-style SigV4 requests, TLS certificate validation and a dedicated non-empty prefix. Use a private bucket. Grant `s3:ListBucket` limited to the prefix and `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` for its objects. An S3-compatible service must support conditional object creation (`If-None-Match: *`). The application verifies SHA-256 by downloading bytes, not by assuming an ETag is a digest. Bucket versioning/object lock may retain previous versions even after logical deletion. Do not disable protective bucket policies just to pass the probe.

### Change configuration

Open **Impostazioni** (Settings) in the sidebar. Storage credentials, path, backend and daily schedule are validated in the GUI. A destination can change only before the first backup/audit/restore run. After that, credential rotation and schedule changes on the same archive are allowed; automatic migration is not implemented. Existing data is never copied or discarded implicitly. Blank credential fields keep existing secrets for the same target. Wait for active jobs to finish before changes.

### HTTPS / reverse proxy

The default loopback URL is suitable for local testing and SSH tunneling. To use a controlled HTTPS reverse proxy, set `GB_PUBLIC_URL` to the exact HTTPS origin before setup (e.g. `https://backup.example.net`), preserve that Host header, and keep the backend reachable only from the proxy. Register the corresponding `/setup/oauth/callback` URI in Google Cloud. If you need a different published port, set `GB_PORT` and `GB_PUBLIC_URL` together. Set `GB_BIND` only if you understand the network exposure; never expose the raw HTTP port publicly. Secure session cookies are enabled for an HTTPS instance. Do not change the instance origin on an already configured test installation without reviewing its OAuth and cookie settings.

## Daily use

- **Panoramica:** start a manual sync, a Full Gmail inventory, or an archive SHA-256 audit; monitor the worker's results.
- **Messaggi:** browse/search archived mail; view sanitized HTML, download the verified original EML or individual attachments. Remote images and scripts are blocked in previews. Restore a verified EML to Gmail only if the original and known restored IDs no longer exist there (a message in Gmail Trash still exists). Restoring inserts into your mailbox; it does not send mail. An ambiguous INSERT blocks retries until manually reconciled.
- **Etichette:** toggle filters. A disabled label excludes a new download even if other labels are enabled. In this development build existing archived copies are retained when a label is turned off; explicit local deletion remains available. This is intentionally non-destructive pending cleanup safety tests.
- **Storico sync:** check run status/errors and event history. Local batch deletion is limited to 100 selections per request. A confirmed local deletion can be irreversible if Gmail no longer has the message.
- **Impostazioni:** test/update storage, schedule and renew Google authorization.

For this development snapshot, Gmail retention is disabled in managed installations; no automatic Gmail trash is permitted. A stable release requires validated independent backup and recovery gates. A local deletion is different from deletion in Gmail.

## Persistence, updates and troubleshooting

Keep both volumes: `state` contains SQLite, credentials and settings; archive storage holds one EML plus JSON metadata per message. Labels are logical catalog views in the portable format; no hardlinks are required. Back up the entire state and archive consistently while the worker is stopped, with restricted access and an independent restore test. Credentials are stored in the private state volume (0600 files), not encrypted by the app; protect it with host/storage encryption and permissions as needed. Do not use `docker compose down -v` on an instance containing backups. Do not point a new instance at an existing archive or the legacy filesystem layout. Import/migration is not available in this snapshot.

For a disposable development deployment, after backing up its data and waiting for running jobs to finish:

```bash
docker compose down
git pull --ff-only
docker compose up -d --build
```

When stable releases are published, pin a version tag instead of tracking `main` and follow that release's upgrade notes. Check status and logs with `docker compose ps` and `docker compose logs app worker`. Do not post private email data, credentials, bootstrap codes or OAuth callback URLs to public issues. If a setup probe fails, check server reachability, credentials, certificate/host-key trust, archive identity and permissions. Do not bypass identity or integrity checks. An interrupted write of EML + metadata can leave an inconsistent pair; audit fails closed, and a later full sync may repair a copy if Gmail still has it. Do not delete the archive or reset the database to fix this.

## Developer tests

Python 3.13 baseline:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

55 tests passed locally: legacy regressions, local filesystem backup/restore, NFS detection with simulated mount, SFTP fake transport, S3 fake service and Botocore request validation, setup/login/reauthorization/settings using simulated Google responses, corruption and identity failures. A real Docker build and clean setup smoke test are defined in CI; live provider integration and a real-browser/Google consent check are outstanding. These results are not a certification of a production backup.

## Releases and license

Use [GitHub Releases](https://github.com/fdm91github/gmail-backupper/releases) for versioned downloads once available. The first release is planned as `v0.1.0`. Immutable SemVer tags identify releases; prereleases use e.g. `v0.1.0-beta.1` and `v0.1.0-rc.1`. Moving `stable` and `latest` tags advance only for approved stable releases; `beta` and `release-candidate` identify validated prereleases. Every published version will have release notes, README/changelog updates and verified tests. No license grant has been published yet; a license is pending maintainer confirmation.

## Support and development

If you find Gmail Backupper useful, you can [sponsor the maintainer on GitHub](https://github.com/sponsors/fdm91github). Support is entirely optional. See [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md) and [issues](https://github.com/fdm91github/gmail-backupper/issues). Update this README and the changelog with functional changes. Close issues only when their acceptance criteria have been verified.
