First stable source release, promoted from the approved DEV5 snapshot.

### Included

- Protected first-run setup, Google OAuth authorization and reauthorization, HTTPS/reverse-proxy and trusted LAN access.
- Multiple Gmail accounts with independent catalogs, OAuth tokens, archives, schedules, label filters and job queues.
- Local, mounted NFS, SFTP and S3-compatible destinations with archive identity checks and verified read-back.
- Full and incremental synchronization, integrity checks, original EML and attachment downloads, sanitized previews and guarded restore.
- Safe handling of disappearing Gmail messages when the expected local copy is verified.
- Live dashboard and run history updates, simplified Italian interface, favicon and coordinated sidebar icon.
- Docker Compose / Portainer deployment and detailed configuration guide.

### Upgrade from DEV4 / DEV5

Finish active and queued jobs, disable schedules temporarily, and take a consistent independent backup of the entire state volume and every configured archive. Rebuild both services from the exact release tag, keeping the same Compose project, environment and mounts. The existing first account, credentials, catalog and archive are retained. The local image name is now gmail-backupper:1.0.0. Verify the running version, logs, dashboard and archive integrity before enabling schedules again. Keep the previous image/commit for rollback.

### Limits

Maintainer acceptance and the DEV5 regression and clean Docker smoke tests are the basis for this first release. Google authorization and a real NFS setup were observed. Simulated SFTP/S3/Google tests are not certification of every provider; perform your own recovery test. Automatic Gmail retention remains disabled in managed installations. Legacy archive import, MFA, and Docker Hub distribution are follow-up work. No new license grant is included; license selection remains pending. Build locally from the source release. No changes to application backup logic were made for this version promotion.
