> **Development candidate 1.3.3:** not yet released or audited. The published stable version is [1.3.2](https://github.com/fdm91github/gmail-backupper/releases/tag/v1.3.2). Do not deploy this development branch on a live archive before the release gate and publication.

> **Docker Hub installation / Installazione Docker Hub:** this guide targets version `1.3.3`. Deploy it only after the release, matching public image and corresponding-source package have been published and verified. Use the exact version or verified digest for both services. Previous version-specific risk acceptances do not apply to 1.3.3. See the [security release procedure](security/RELEASE-GATE.md). Version-specific corresponding source and notices must be available at [the 1.3.3 distribution release](https://github.com/fdm91github/gmail-backupper-distribution/releases/tag/v1.3.3) before the public image is pushed. / Questa guida riguarda la 1.3.3: installarla solo dopo la verifica della release, dell'immagine pubblica e dei sorgenti corrispondenti. Le approvazioni delle versioni precedenti non si estendono alla nuova versione.

>


# Gmail Backupper

> **1.3.3 exclusion editor / Editor esclusioni:** up to 128 rules per account, compact scrollable summaries with clear enabled/disabled states, modal editing and removal confirmation, non-saving preview dialog preserving all draft fields, and fully localized option labels (EN/IT/ES/FR). Regex time and aggregate input limits remain unchanged. Back up before upgrading; once a catalog contains more than 32 rules, 1.3.2 cannot read that policy. Never downgrade in place: use a verified pre-upgrade snapshot in a fresh instance. / Fino a 128 regole per account, elenco compatto con stato evidente, modifica e conferma di rimozione in dialog, anteprima senza salvataggio che conserva i campi e opzioni tradotte nelle quattro lingue. Limiti regex invariati. Non eseguire downgrade in-place, in particolare dopo aver superato 32 regole.

[English guide](#english-guide) · [Guida italiana](#guida-italiana)



> **1.3.1 features / Funzionalità:** account-local notification dismissal, bounded retry and reconciliation of Gmail message-read 404s, opt-in age-based Gmail Trash cleanup with permanent protection of the verified local copies, and portable instance backup/recovery. Retains per-account schedules, label management, OAuth renewal, MFA and verified restore. Minute polling is not genuine Google Pub/Sub push. Availability is subject to a verified release; this source alone is not proof of publication or a successful release audit.
>
> **1.3.1 storage changes:** SFTP sessions are scoped to a single backend instance/job for sync, audit and snapshot transfers; failures discard the channel without automatically replaying a write. Fingerprint pinning and object verification are unchanged. The snapshot reads each original sidecar once. No production throughput claim is made before real-backend benchmarks.

> **1.3.1 safety changes:** managed administrator sessions are revoked when the configured public origin changes (including the first upgrade to this origin binding). MFA configuration and recovery codes are retained; sign in again. Password verification uses a bounded per-source attempt budget and concurrent-work limit. Health separates sync, audit and restore outcomes; cleanup candidate counts are zero when disabled and exclude label-policy exclusions and restored IDs. Unresolved archive intents report a failed health state. / Al cambio di origine pubblica (anche alla prima migrazione) occorre autenticarsi di nuovo; configurazione MFA e codici di recupero restano invariati.

> **Important / Importante:** after the first cleanup protection marker has been committed, never downgrade to a version that lacks those protections. Maintain independent coherent state and archive backups. / Dopo la prima protezione permanente non effettuare downgrade a versioni che non la rispettano. Mantieni backup indipendenti e coerenti di stato e archivi.

## Docker Hub installation — copy/paste Compose / Installazione Docker Hub

No Git clone, GHCR credentials or local build is required for a public image. / Nessun clone, credenziale GHCR o compilazione locale è necessario per un'immagine pubblica.

1. Read the English or Italian preparation guide below (network origin, backend, Google OAuth and permissions). / Leggi la guida per rete, storage, OAuth e permessi.
2. Choose exactly one complete Compose below. For CLI save it as `compose.yaml` in a dedicated directory and set `COMPOSE_PROJECT_NAME=gmail-backupper` in `.env` for a new installation. In Portainer choose **Stacks → Add stack → Web editor**, name the stack, paste the complete file and enter the required environment variables. Existing installations must keep their actual stack name, all existing mounts and settings. / Scegli un solo Compose completo; conserva nome e mount effettivi se aggiorni.
3. Run `docker pull docker.io/fdm91/gmail-backupper:1.3.3`, then `docker compose config --quiet`, `docker compose pull` and `docker compose up -d --no-build` (or **Deploy the stack** in Portainer). Keep schedules disabled until storage, OAuth, backup and recovery checks pass. / Verifica pull, configurazione, storage e ripristino prima di abilitare la pianificazione.

| Storage / Destinazione | Complete file / File completo | Required extra variables / Variabili |
| --- | --- | --- |
| Docker volume, SFTP or S3 | [compose.dockerhub.yaml](compose.dockerhub.yaml) | none / nessuna |
| Existing host directory | [compose.dockerhub.local.yaml](compose.dockerhub.local.yaml) | `GB_ARCHIVE_PATH` |
| NFS/NAS plus Docker volume | [compose.dockerhub.nfs.yaml](compose.dockerhub.nfs.yaml) | `GB_NFS_SERVER`, `GB_NFS_EXPORT` |
| Host directory plus NFS/NAS | [compose.dockerhub.local-nfs.yaml](compose.dockerhub.local-nfs.yaml) | all three / tutte e tre |

All variants use a private local state volume, the same image for app and worker, non-root image defaults, read-only root filesystem, dropped capabilities, no-new-privileges and the application health check. `GB_BIND` defaults to loopback; do not expose the HTTP port to the Internet. SFTP/S3 credentials belong in the application's wizard, not the Compose file. / Tutte le varianti mantengono il profilo protetto; credenziali SFTP/S3 nel wizard.

### A. Docker volume / SFTP / S3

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

### B. Host directory / Directory host

Create a dedicated directory with correct UID/GID access first (section 3B); never change ownership of a populated archive blindly. / Prepara la directory e verifica i permessi prima del deploy.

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
    - type: bind
      source: ${GB_ARCHIVE_PATH:?Set GB_ARCHIVE_PATH to an existing absolute directory}
      target: /storage/local
      bind:
        create_host_path: false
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
```

### C. NFS / NAS

Configure the dedicated export first (section 3C). Keep the same volume driver options during upgrades. / Prepara l'export prima del deploy.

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
    - nfs:/storage/nfs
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
  nfs:
    driver: local
    driver_opts:
      type: nfs
      o: "addr=${GB_NFS_SERVER:?Set GB_NFS_SERVER},nfsvers=4,rw,hard,timeo=600,retrans=2"
      device: ":${GB_NFS_EXPORT:?Set GB_NFS_EXPORT}"
```

### D. Host directory + NFS / Directory host + NFS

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
    - nfs:/storage/nfs
    - type: bind
      source: ${GB_ARCHIVE_PATH:?Set GB_ARCHIVE_PATH to an existing absolute directory}
      target: /storage/local
      bind:
        create_host_path: false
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
  nfs:
    driver: local
    driver_opts:
      type: nfs
      o: "addr=${GB_NFS_SERVER:?Set GB_NFS_SERVER},nfsvers=4,rw,hard,timeo=600,retrans=2"
      device: ":${GB_NFS_EXPORT:?Set GB_NFS_EXPORT}"
```

## English guide

Gmail Backupper is a self-hosted application for keeping complete EML messages and attachments in your own storage. It includes a private web interface, multiple Gmail accounts, incremental and full backups, verified downloads and guarded restore. Version 1.1.0 adds an optional host-directory mount, English/Spanish/French/Italian, and optional administrator TOTP MFA. Gmail cleanup is optional per mailbox and disabled by default. An importer for the legacy Gmail Archive format is not included.

**Read sections 1–5 before starting any containers.** Choose the network origin, backend, mounts, Google credentials and project name first. Sections 6–10 describe deployment, onboarding and operation. The English UI labels below assume English is selected. The browser language is detected automatically; choose English, Español, Français or Italiano from the compact language dropdown at the top right of any page. Version 1.3.1 retains the uniform viewport background introduced in 1.1.1 across all application pages. The default fallback is English.

### 1. Requirements and source files

- Linux host with Docker Engine and Compose v2 (a recent version supporting bind `create_host_path`), or Portainer Docker Standalone. Both services run as non-root UID/GID `10001:10001` with no Docker socket or mount privileges.
- Sufficient space, inodes and RAM (individual EML limit 150 MiB). Each Gmail account needs a dedicated initially empty archive directory/prefix.
- Outbound Google HTTPS access, a Google Cloud project and OAuth Web client. Keep the primary state volume on a private local filesystem, not NFS. It contains catalog(s), OAuth/storage secrets, settings, administrator security database and session key; back it up separately from EML/metadata. Secrets are not encrypted by the app; protect state and backups with host/storage encryption and permissions as needed.
- Use the public Docker Hub image with the complete image-only Compose above. Confirm the exact tag is pullable; retain its digest for reproducibility. The public corresponding-source and third-party notice package is linked above. No broader license grant is implied.

### 2. Configure access and environment before deployment

Create a `.env` next to the Compose files, or enter the same variables in Portainer before deploying. Choose the canonical OAuth origin now; the callback, cookie security and proxy configuration must agree. Example for access through localhost or SSH:

```dotenv
GB_BIND=127.0.0.1
GB_PORT=8766
GB_PUBLIC_URL=
GB_DEFAULT_LANGUAGE=en
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `GB_BIND` | `127.0.0.1` | Host publication interface. Restrict to loopback or a trusted private interface. |
| `GB_PORT` | `8766` | Host port and automatic localhost OAuth port. Container port is always 8766. |
| `GB_PUBLIC_URL` | empty | Canonical HTTPS origin, or an explicit HTTP loopback origin. No path, query or trailing callback. |
| `GB_DEFAULT_LANGUAGE` | `en` | Fallback UI language (`en`, `es`, `fr`, `it`); browser preference or explicit selection takes precedence. |
| `GB_ARCHIVE_PATH` | unset | Absolute existing host directory, used with variants B/D. |
| `GB_NFS_SERVER` / `GB_NFS_EXPORT` | unset | NAS address and export, used with variants C/D. |
| `GB_IMAGE` | `docker.io/fdm91/gmail-backupper:1.3.3` | Pin a published version or verified digest for both services. |

**Access choices:**

- Same-host browser or SSH tunnel: bind `127.0.0.1`; canonical URL `http://localhost:8766`. From a remote computer, keep the tunnel open during Google consent and use that URL on your computer. Add `-i /path/to/private-key` if necessary; never use the public key as the private identity file.
- Trusted LAN: bind the host's private IP (or explicitly all interfaces, with Docker-aware firewall filtering); leave `GB_PUBLIC_URL` empty. The LAN page works but OAuth must be completed from localhost or a tunnel to a loopback-accessible published port. The app validates literal private Host values and direct peer IPs; arbitrary DNS hosts are rejected. Raw HTTP is not encrypted. Never expose port 8766 directly to the Internet.
- HTTPS reverse proxy: choose a real DNS name and valid TLS certificate. For a proxy on the same host network, use the settings below and forward `https://backup.example.net` to `http://127.0.0.1:8766`. Preserve the original Host and forwarded protocol, do not rewrite the callback or put the app under a path prefix. A separate proxy container needs a reachable private host IP or shared network; its own loopback is not the Docker host. A remote proxy must use a trusted private/VPN route and backend firewall limited to the proxy. Enable HTTPS redirection and restrict administrator access. The browser must be able to reach the OAuth callback. Avoid logging callback query strings.

SSH tunnel example (run on your computer after deployment):

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8766:127.0.0.1:8766 user@docker-host
```

HTTPS `.env` example (same-host proxy):

```dotenv
GB_PUBLIC_URL=https://backup.example.net
GB_BIND=127.0.0.1
GB_PORT=8766
GB_DEFAULT_LANGUAGE=en
```

### 3. Prepare the archive backend before deployment

Choose one or more backends for the accounts you will add. Keep the same Compose project name and all required overrides for future upgrades. The web form configures the destination *inside* the container or remote service; it cannot mount host paths or NFS itself. The archive identity marker `.gmail-backupper-volume` prevents adoption of another account/instance's archive. Never point a fresh instance at an existing legacy archive.

#### 3A. Local: Docker-managed volume

The base Compose files mount the named `archive` volume at `/storage/local` in both services. No additional Compose file or variable is required. Later choose **Local**, and **Directory (Local, NFS, SFTP)** = `gmail-backup`. The effective directory is `/storage/local/gmail-backup` within the Docker volume. Use `docker volume inspect` or Portainer to identify the project-scoped volume; do not assume Docker's data-root path.

#### 3B. Local: custom directory on the Docker host

For a **new empty destination**, create a dedicated existing host directory (example `/backup/custom/gmail`). With rootful Docker and no user namespace remapping, the following creates it with the service identity. Do not run this command on an existing archive to change its ownership; inspect the actual mapping for rootless/user-namespace installations. Never use world-writable permissions.

```bash
sudo install -d -m 0700 -o 10001 -g 10001 /backup/custom/gmail
ls -ldn /backup/custom/gmail
```

Add to `.env` or Portainer environment:

```dotenv
GB_ARCHIVE_PATH=/backup/custom/gmail
```

Select the complete host-directory Compose B (or D for combined storage) above. It replaces the archive mount in **both** `app` and `worker` with this absolute host directory, while leaving `state:/data` unchanged. The bind uses `create_host_path: false`: a missing path fails instead of silently creating another directory. Ensure the host filesystem is mounted and available before containers start. Setting the variable alone does not change mounts; use the complete matching file. For a manually edited Compose stack merge the following in both services' existing `volumes` list, replacing only `archive:/storage/local`:

```yaml
- type: bind
      source: ${GB_ARCHIVE_PATH:?Set GB_ARCHIVE_PATH}
      target: /storage/local
      bind:
        create_host_path: false
```

Later choose **Local**, directory `gmail-backup`. The actual host archive is `/backup/custom/gmail/gmail-backup`. Other accounts can use sibling directories under the same mount. Keep the marker and all objects/metadata. On an existing populated installation, this is a storage migration, not an ordinary upgrade: see section 10; never switch to an empty directory or delete the original volume.

#### 3C. NFS / NAS

1. Enable NFS on the NAS, create/select a dedicated export (example `/GmailArchive`), authorize only the actual Docker host's source IP, allow read/write on a trusted LAN/VPN. Use NFSv4 over TCP 2049; keep root squash. Grant UID/GID `10001:10001` write/traverse rights or map all users to a dedicated authorized NAS identity. Do not change unrelated files' permissions.
2. Add these variables before deployment and select the complete NFS Compose C or D above. Its Docker local driver mounts a hard NFSv4 export into both containers at `/storage/nfs`; minor version is negotiated. Hard mounts may block during an outage until the server returns.

```dotenv
GB_NFS_SERVER=nas.example.net
GB_NFS_EXPORT=/GmailArchive
```

3. Manual Compose alternative: append `nfs:/storage/nfs` in the shared service mounts (or both services) and merge this volume into the existing top-level `volumes:` mapping, keeping `state` and `archive`:

```yaml
nfs:
    driver: local
    driver_opts:
      type: nfs
      o: "addr=192.0.2.20,nfsvers=4,rw,hard,timeo=600,retrans=2"
      device: ":/GmailArchive"
```

Replace the example address/export. Alternatively mount NFS persistently on Linux, verify with `findmnt -T /mnt/gmail-nfs`, and bind the actual mount into **both** services at `/storage/nfs` using `create_host_path: false`. Arrange startup ordering to ensure the actual NFS mount exists. Do not use more than one NFS mount method; the app refuses a non-NFS fallback. Existing Docker volume driver options may not change automatically on redeploy; inspect the real mount and plan migration if necessary.

4. After deployment, verify the mount as described in section 6; later choose **NFS (mounted volume)**, directory `gmail-backupper` (relative to `/storage/nfs`). No NFS password/IP is entered in the GUI.

#### 3D. SFTP

Prepare a reachable SSH/SFTP server with a dedicated restricted account and writable private parent, e.g. `/backups` in the account's SFTP-visible filesystem. A chroot changes the visible root. The server must support list, directory creation, file create/read/delete and OpenSSH `posix-rename@openssh.com` for atomic replacement. No Docker mount is required; both services need outbound connectivity. Prefer a dedicated key; generate it on your trusted administration machine and install only its public key on the server. Obtain the actual server host-key fingerprint (not the client-key fingerprint) from a trusted server console or administrator:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/gmail-backupper-sftp
# On the SFTP server / Sul server SFTP:
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
# From a trusted client / Da un client fidato:
sftp -P 22 -i ~/.ssh/gmail-backupper-sftp backup-user@nas.example.net
```

Verify that the negotiated server key matches the independently obtained fingerprint; never blindly accept a keyscan result. Use these GUI fields later:

| Field | Example |
| --- | --- |
| Storage type | SFTP |
| Directory (Local, NFS, SFTP) | `/backups/gmail-backupper` (absolute SFTP-visible directory) |
| Server / Port | `nas.example.net` / `22` |
| Username | `backup-user` |
| Host key SHA-256 fingerprint | verified `SHA256:...` |
| Authentication | Password or Private key |
| SFTP password | only for password auth |
| OpenSSH / PEM private key | complete private key text (Ed25519, RSA, ECDSA supported) |
| Key passphrase (optional) | only if the key is encrypted |

Use a new empty directory; leave S3 fields empty. Enter secrets only over HTTPS or SSH tunnel. The app verifies the pinned key and probes storage; do not bypass it. A changed server key is part of destination identity and may require a maintenance/migration procedure for populated archives.

#### 3E. S3 / S3-compatible

Prepare a private bucket and dedicated non-empty prefix (example `gmail-backupper`), HTTPS endpoint with trusted certificate, signing region and dedicated credentials. Use the provider's least-privilege policy and block public access. Both containers need outbound HTTPS/DNS. The backend uses SigV4, path-style addressing, explicit access/secret credentials (no session-token field), list/HEAD/get/put/delete and conditional create (`If-None-Match: *`). It verifies SHA-256 by downloading bytes; ETag is not a checksum. The app does not perform client-side encryption. Use storage encryption and independent recovery as appropriate. For AWS in a dedicated bucket, an example policy (replace bucket/prefix) is:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::example-gmail-archive"},
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": "arn:aws:s3:::example-gmail-archive/gmail-backupper/*"}
  ]
}
```

Bucket-level ListBucket on a dedicated bucket allows HEAD of absent objects to return 404 rather than ambiguous 403. Shared buckets or KMS policies need provider-specific permissions; do not broaden access to unrelated objects. Object Lock or retention rules can conflict with the probe; versioning can retain old object versions. Verify compatibility rather than assuming all S3 services behave identically.

| Field | AWS | Compatible service |
| --- | --- | --- |
| Storage type | S3 / S3-compatible | S3 / S3-compatible |
| HTTPS endpoint (blank for AWS) | empty | `https://s3.example.net` (HTTPS origin only) |
| Region | `eu-west-1` | provider signing region |
| Bucket | `example-gmail-archive` | actual private bucket |
| Dedicated prefix | `gmail-backupper` | `gmail-backupper` |
| Access key / Secret key | dedicated credentials | dedicated credentials |

The generic Directory field is ignored for S3; use the prefix. No path, query or credentials in the endpoint URL, no HTTP or disabled TLS verification. The wizard probes write, read-back, replacement and deletion.

### 4. Prepare Google OAuth before deployment

Each owner supplies their own Google OAuth Web client. Never use the Gmail password in this app.

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create/select a dedicated project. Enable [Gmail API](https://console.cloud.google.com/apis/library/gmail.googleapis.com).
2. In [Google Auth Platform](https://console.cloud.google.com/auth/overview), configure Branding (name, support/contact email), Audience (External for personal Gmail; Internal only for eligible Workspace). In Testing add the Gmail addresses that will authorize as test users.
3. In Data Access configure `https://www.googleapis.com/auth/gmail.modify` (restricted scope, needed for read/restore; managed auto-deletion remains disabled). Follow Google consent/verification and Workspace policy.
4. In [Clients](https://console.cloud.google.com/auth/clients) create **Web application**, not Desktop app. Add the exact Authorized redirect URI from your chosen origin:

| Deployment | Authorized redirect URI |
| --- | --- |
| Default local / SSH tunnel | `http://localhost:8766/setup/oauth/callback` |
| Custom local port example | `http://localhost:9876/setup/oauth/callback` |
| HTTPS proxy | `https://backup.example.net/setup/oauth/callback` |

Match scheme, hostname, port and path exactly. No raw non-loopback LAN IP or wildcard; no JavaScript origins needed for the server-side flow. Save Client ID and Client secret privately for onboarding. For an External app in Testing, refresh tokens covering Gmail scopes normally expire after seven days. Follow Google's [server-side OAuth guide](https://developers.google.com/identity/protocols/oauth2/web-server) and [token expiration](https://developers.google.com/identity/protocols/oauth2#expiration); `invalid_grant` can require reauthorization.

### 5. Choose Compose files and validate configuration before deployment

Select the matching complete Docker Hub Compose A–D above. Save it as `compose.yaml` or paste it into Portainer's **Web editor**. Do not choose Git repository or add a build context for an image-only deployment. Preserve the existing project name and resolved mounts when updating. Configure the environment variables from sections 2–3. Validate with `docker compose config --quiet` and `docker compose config --services`. Review mounts privately before deployment.

### 6. Deploy once, then verify both services

Only now start the containers. On CLI use the chosen image-only Compose; on Portainer click Deploy the stack. Never build locally for this installation.

```bash
docker compose pull
docker compose up -d --no-build
docker compose ps
docker compose exec app python -c "import gmail_archive; print(gmail_archive.__version__)"
docker compose exec worker python -c "import gmail_archive; print(gmail_archive.__version__)"
```

Expect `1.3.3` in both services. Health reports `setup required` until onboarding is complete; the worker waits. In Portainer use the **Console** of each container (shell `/bin/sh`) for commands after `exec ...`. For the selected custom Local or NFS mount, repeat the following in each container console. Set `root=/storage/local` for custom Local, or `root=/storage/nfs` for NFS. Check mountinfo and permissions; for NFS the filesystem must be nfs/nfs4 and the server/export expected. A temporary private probe tests write, rename, read and removal without touching email data.

```sh
id
root=/storage/local
# For NFS / Per NFS: root=/storage/nfs
grep " $root " /proc/self/mountinfo
ls -ldn "$root"
(
  set -eu
  umask 077
  probe=$(mktemp -d "$root/.gb-probe.XXXXXXXX")
  trap 'rm -f -- "$probe/test" "$probe/test-renamed"; rmdir -- "$probe"' EXIT
  printf 'GMAIL_BACKUPPER_STORAGE_OK\n' > "$probe/test"
  mv "$probe/test" "$probe/test-renamed"
  cat "$probe/test-renamed"
  stat -c '%u:%g %a %n' "$probe/test-renamed"
)
```

Expect `GMAIL_BACKUPPER_STORAGE_OK`, mode 600 and service UID/GID or the configured NAS-mapped owner. For custom Local also confirm Docker inspect shows the intended absolute host source. If anything fails, stop and correct the infrastructure, not unrelated data permissions. For SFTP/S3 the wizard performs the end-to-end remote probe. Check logs with `docker compose logs app worker` without exposing secrets.

### 7. First-run wizard

1. Open the canonical URL chosen in section 2 (start the SSH tunnel now if needed). Choose **English** at the top. Retrieve the one-time setup code (not printed in logs):

```bash
docker compose exec app cat /data/bootstrap-token
```

2. On **Unlock setup**, enter the **Setup code**, select **Continue**. In Portainer run `cat /data/bootstrap-token` in the web/app console. Do not share the code.
3. Under **Administrator**, choose username (letters, digits, dot, underscore or hyphen) and password (12–256 characters). Confirm it. There is no default password. MFA is configured only after setup.
4. Under **Google account**, enter Gmail address, Client ID and Client secret prepared earlier. Confirm the displayed redirect URI matches Google Cloud.
5. Under **Backup destination**, select **Storage type** and fill in the fields from section 3. For Local/NFS enter a relative account directory, not the host mount path. For SFTP/S3 use the dedicated remote credentials and target. Under **Schedule**, select the frequency, time and IANA time zone; weekly and monthly schedules also use the selected day. Leave automatic synchronization disabled until validation succeeds.
6. Select **Save and authorize with Google**. Grant consent for the exact Gmail address. Keep the same browser, canonical URL and tunnel. The app checks state, PKCE and account identity. On **Verify and finish**, select **Labels to synchronize**; Drafts, Spam and Trash are excluded by default. A message with any excluded label is not downloaded. Existing copies are kept unless the administrator explicitly confirms local deletion; messages with multiple labels are included in the review and Gmail is never modified.
7. Select **Verify storage and finish setup**. The app initializes the identity marker and probes the destination. On failure verify permissions, credentials, DNS, fingerprint or TLS; never delete an existing archive or reset the database to get past a probe. Login when setup finishes. Check **Overview** and intended destination, automatic deletion disabled. Do not assume a backup exists just because setup completed.

### 8. Optional MFA after onboarding

MFA protects the single local web administrator (and every connected Gmail account), not Google OAuth. Password-only login remains available until the administrator explicitly enables MFA. Use a configured HTTPS origin with Secure cookies or localhost through an SSH tunnel. Keep the host and phone clocks synchronized.

1. Sign in, open **Security** in the sidebar (also linked from **Settings**), select **Set up two-factor authentication** and confirm the administrator password.
2. Scan the locally generated QR code using a standard TOTP authenticator (e.g. Google Authenticator, Microsoft Authenticator), or enter the displayed secret manually. Enter a valid six-digit code within 10 minutes and select **Enable two-factor authentication**. The secret is not transmitted to external QR services.
3. Save the ten **Recovery codes** securely; each is single-use, shown once and stored only as a hash. After MFA is enabled, other sessions are revoked. Sign out and sign in: password first, then a code from the authenticator or an unused recovery code. A code already used in its time step is rejected; wait for a new code. The password-only stage expires after five minutes and cannot access account, download, restore or OAuth routes. Repeated factor failures are limited across restarts. Web sessions have a server-side eight-hour lifetime; logout revokes the current session.
4. To disable or rotate recovery codes, open **Security**, enter the password and a valid second factor, choose **Generate new recovery codes** or **Disable two-factor authentication**. Other sessions are revoked; new codes replace previous ones. Keep `web-auth.sqlite3` inside the private state backup; the TOTP secret is sensitive.

**Emergency local recovery:** only an authorized Docker host administrator with access to the private state volume may reset MFA. Use your actual Compose project and overrides, stop the web service and run the local recovery command; the worker and archives are not reset. This explicitly disables MFA and invalidates web sessions, not the password or Google tokens. Re-enroll after login. Do not delete the security database to bypass MFA.

```bash
docker compose stop app
docker compose run --rm --no-deps app python -m gmail_archive.mfa reset --confirm disable-mfa
docker compose up -d app
```

### 9. Back up, manage accounts and restore

- **First backup:** check destination, capacity, worker, retention disabled and independent recovery plan. Select **Full backup** in **Overview**. **Sync now** also falls back to full if no baseline exists. **History** and operation detail update every four seconds while visible; no extra Gmail calls for polling. Wait for **Completed**, inspect counts and download representative originals. Run **Verify integrity** (SHA-256); then run a manual incremental sync and a controlled restore test. Enable the selected schedule in **Settings** only after successful validation. Review the top-right **Notifications** panel for failed operations. Minute polling is near-real-time, not Gmail push. A late start after the configured local time may queue that day's job immediately. One worker serializes jobs across accounts; an unavailable hard NFS mount can delay others.
- **Additional accounts:** **Gmail accounts → Add account**. Use another address; leave both OAuth fields blank to reuse the first client's credentials (add Google test user if needed), or use a separate Web client with the same callback. Choose a separate initially empty directory/prefix, re-enter SFTP/S3 credentials as needed, and keep schedule disabled initially. Select **Add and authorize with Google**. Review **Labels**, full backup, integrity and delta before enabling scheduling. Each account has separate state, token, catalog, archive marker, queue and schedule; the first account retains its original paths, additional ones under `/data/accounts/<account-id>/`. Account-scoped URLs isolate tabs; the single administrator sees all accounts. Account removal and automatic migration are not available.
- **Messages:** browse/search, view sanitized previews (no scripts or remote images), download original EML or attachments after verification. **Restore to Gmail** inserts a verified message only when all known original/restored IDs are absent; a message in Trash still exists. Restore does not send mail. Ambiguous INSERT blocks automatic retry. **Delete local copy** or batch deletion (max 100 selections) changes only the local archive and can be irreversible if Gmail lacks the message. Disabled labels preserve existing copies. Copies protected by Gmail cleanup cannot be removed by the application, including bulk and label cleanup.
- **Gmail cleanup:** in the account's Settings, explicitly opt in, choose the age in days and the maximum messages per operation. Two complete verified inventories and the current remote RAW hash/age/labels are required. The worker commits irreversible local protection before moving mail to Trash. Drafts, spam, Trash, protected or disabled labels and restored mail are excluded. Gmail may purge Trash automatically. Disable cleanup before maintenance. App-level protection is not WORM or a replacement for independent backups. Do not downgrade after protection exists.
- **Notifications:** dismiss individual entries using X or clear all for the current account; historical runs/events remain intact and new failures remain visible.
- **Incremental synchronization:** Gmail history describes events since the last checkpoint. A `messagesDeleted` record marks remote absence while preserving EML. A message GET 404 is retried twice after normal reads. A persistent 404 only logs `REMOTE_REMOVED` if Gmail history confirms removal and the expected non-draft/non-excluded local EML verifies. A missing/corrupt expected copy or ambiguous error fails without advancing the cursor. A stale history cursor falls back to full; full rescans also occur for changed label policy or the default seven-day interval. Do not blindly ignore 404s or advance checkpoints manually. Read [Gmail synchronization documentation](https://developers.google.com/workspace/gmail/api/guides/sync). Original email content, label names and diagnostic codes are not translated.

#### Renew Gmail authorization or replace an OAuth Web client

Open the existing Gmail account in **Settings → Google authorization**. Use **Renew consent with current client** even when the previous token is expired, or create a new **Web application** OAuth client in Google Cloud Console, enable Gmail API, configure the consent screen and register the exact redirect URI shown by the app (for example `http://localhost:8766/setup/oauth/callback` through the canonical loopback/tunnel, or `https://backup.example.net/setup/oauth/callback`). Enter both new credentials and choose **Save new client and authorize with Google**. Select the same Gmail account; a different account must be added separately. The application requires an offline refresh token and verified Gmail identity before selecting the new private credential pair. A running job blocks activation; queued jobs are preserved. No reinitialization of storage, history, labels or account data is required. No restart is required. For managed installations, do not use the legacy desktop OAuth CLI.

Keep a consistent, restricted backup of the entire state volume; after rotation, the active credential filenames are referenced by the account's `config.json`, not necessarily the initial `client_secret.json` and `token.json`. Failed pre-commit validation or cancelled consent preserves the previous local configuration; an ambiguous disk commit preserves both pairs and requires local verification. Google may independently invalidate older grants; verify a manual incremental sync and recovery before revoking the old client, and check whether other accounts still use it. Never paste secrets into Compose, logs, public issues or documentation.

### 10. Upgrade, backup, migration and troubleshooting

For an existing deployment do **not** change storage or stack name merely to upgrade. Complete active/queued jobs, disable schedules temporarily, quiesce services and take a consistent restricted backup of the entire state volume and every archive. Preserve original image/tag, Compose configuration, environment, NFS/local mounts and data. Upgrading from 1.0.0 requires signing in again; existing 1.1.0 MFA enrollment and security state remain unchanged. MFA is never enabled automatically. No wizard, catalog reset or new backup is required merely to upgrade. Pin the version tag rather than tracking main. Example image-only upgrade, keeping the existing Compose project and storage configuration:

```bash
docker compose stop app worker
# Take a consistent state/archive backup now / Crea ora un backup coerente state/archivi
# Set GB_IMAGE=docker.io/fdm91/gmail-backupper:1.3.3 in .env (or pin its verified digest).
docker compose config --quiet
docker compose pull
docker compose up -d --no-build
```

For Portainer, keep the existing stack and volume mappings and set `GB_IMAGE` to `docker.io/fdm91/gmail-backupper:1.3.3` (or its verified digest), then enable re-pull and redeploy. For an existing Git-managed stack, save the original Compose/environment, inspect all actual mounts and preserve any additional Compose overlays before detaching from Git; detach is not directly reversible. Verify both containers really use the pulled version, health, login and archive integrity. Re-enable schedules after checks. Never use `docker compose down -v` on production data. After cleanup protection has been committed, older images are not valid rollbacks; preserve every newly protected EML and the corresponding current database. With MFA enabled, downgrading to a version without MFA removes that protection; do not expose the old application as a normal rollback. Use a private maintenance window, preserve the complete state and security database, and restore the consistent previous backup only if required. Test recovery independently.

**Migrating a populated local volume to a host directory:** this is not automatic. Quiesce both services, back up state and all archives, identify the actual old volume using container inspect, copy the complete archive tree including hidden identity markers, objects and metadata to the dedicated new path (preserving all account-relative paths and ownership), compare file inventories and SHA-256, verify UID/GID access. Apply the matching host-directory Compose B/D and `GB_ARCHIVE_PATH` only after verification; retain the old volume read-only/intact for rollback. Do not edit the archive identity, SQLite paths or account destination to force adoption. Start and audit each account before resuming jobs. If any verification fails, restore the previous mount with the same preserved state. Legacy-format import is a different task and is not included.

**Troubleshooting:**

| Symptom | Check |
| --- | --- |
| Host rejected / LAN OAuth unavailable | Correct `GB_PUBLIC_URL`, Host, port, trusted peer and exact callback. Start OAuth at canonical localhost/tunnel or HTTPS origin. |
| OAuth 303 blocked by CSP | Pull the verified current version; Google OAuth form redirect origin is allowed only on relevant setup/settings routes. Never disable CSP or CSRF. |
| Storage probe fails | Inspect both mounts, UID mapping, NFS type, server connectivity, TLS, pinned SFTP fingerprint, S3 permissions and archive marker. Do not reset state or delete marker. |
| Login/MFA fails | Correct password, clock sync, fresh unused TOTP or recovery code; wait on rate limit. Authorized local reset only as section 8. |
| Backup fails | Inspect History, worker logs and API errors. Preserve data/checkpoint; do not reset SQLite. |
| Portainer shows old version | Pull the pinned image and recreate both services; verify image IDs and digests. Preserve volumes. |

**Developer validation:** use Python 3.13 and the test suite, including TOTP RFC vector, replay/concurrency, session revocation, recovery, cross-account isolation and localization. The designated host release audit exercises Compose and clean setup; synthetic tests do not certify every external provider or a real authenticator/browser combination. Perform real recovery tests before relying on your installation.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

See [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [Releases](https://github.com/fdm91github/gmail-backupper/releases) and [Issues](https://github.com/fdm91github/gmail-backupper/issues). Report security issues privately; never attach real EML, credentials, callback URLs, session cookies or recovery codes to public issues.

---

## Guida italiana

Gmail Backupper è un’applicazione self-hosted per conservare messaggi EML completi e allegati nel proprio storage. Include interfaccia web privata, più account Gmail, backup incrementali e completi, download verificati e ripristino protetto. La versione 1.1.0 aggiunge il mount facoltativo di una directory host, inglese/spagnolo/francese/italiano e MFA TOTP facoltativo per l’amministratore. La pulizia Gmail è facoltativa per casella e disattivata per impostazione predefinita. L’importatore del formato precedente Gmail Archive non è incluso.

**Leggi le sezioni 1–5 prima di avviare qualsiasi container.** Scegli prima origine di rete, backend, mount, credenziali Google e nome del progetto. Le sezioni 6–10 descrivono deploy, onboarding e utilizzo. Le voci della GUI in questa guida presuppongono che sia selezionato Italiano. La lingua del browser viene rilevata automaticamente; scegli English, Español, Français o Italiano dal menu a tendina compatto in alto a destra in qualsiasi pagina. La versione 1.3.1 conserva lo sfondo uniforme introdotto nella 1.1.1 in tutte le pagine applicative. La lingua di fallback predefinita è l’inglese.

### 1. Requisiti e sorgenti

- Host Linux con Docker Engine e Compose v2 (versione recente che supporta `create_host_path` per i bind mount), oppure Portainer Docker Standalone. Entrambi i servizi operano senza root, come UID/GID `10001:10001`, senza Docker socket o privilegi di mount.
- Spazio, inode e RAM sufficienti (limite 150 MiB per EML). Ogni account Gmail richiede una directory/prefisso di archivio dedicato e inizialmente vuoto.
- Accesso HTTPS in uscita verso Google, progetto Google Cloud e client OAuth Web. Mantieni il volume state primario su filesystem locale privato, non NFS. Contiene cataloghi, segreti OAuth/storage, impostazioni, database di sicurezza amministratore e chiave di sessione; fanne il backup separatamente da EML/metadati. I segreti non sono cifrati dall’app; proteggi state e backup con cifratura e permessi del sistema/storage secondo necessità.
- Usa l'immagine Docker Hub pubblica e uno dei Compose completi qui sopra. Verifica che il tag sia scaricabile e conserva il digest per riproducibilità. I sorgenti corrispondenti e le informative di terze parti sono collegati sopra. Non si presume una licenza più ampia.

### 2. Configura accesso e ambiente prima del deploy

Crea un `.env` accanto ai file Compose, oppure inserisci le stesse variabili in Portainer prima del deploy. Scegli ora l’origine OAuth canonica; callback, sicurezza dei cookie e proxy devono essere coerenti. Esempio per accesso tramite localhost o SSH:

```dotenv
GB_BIND=127.0.0.1
GB_PORT=8766
GB_PUBLIC_URL=
GB_DEFAULT_LANGUAGE=en
```

| Variabile | Default | Funzione |
| --- | --- | --- |
| `GB_BIND` | `127.0.0.1` | Interfaccia di pubblicazione host. Limita al loopback o a un’interfaccia privata fidata. |
| `GB_PORT` | `8766` | Porta host e porta OAuth localhost automatica. La porta container è sempre 8766. |
| `GB_PUBLIC_URL` | vuoto | Origine HTTPS canonica, o origine HTTP loopback esplicita. Nessun path, query o callback finale. |
| `GB_DEFAULT_LANGUAGE` | `en` | Lingua GUI di fallback (`en`, `es`, `fr`, `it`); prevalgono preferenza browser o selezione esplicita. |
| `GB_ARCHIVE_PATH` | non impostata | Directory host assoluta esistente, utilizzata nelle varianti B/D. |
| `GB_NFS_SERVER` / `GB_NFS_EXPORT` | non impostate | Indirizzo NAS ed export, usati nelle varianti C/D. |
| `GB_IMAGE` | `docker.io/fdm91/gmail-backupper:1.3.3` | Fissa una versione pubblicata o il digest verificato per entrambi i servizi. |

**Modalità di accesso:**

- Browser sullo stesso host o tunnel SSH: bind `127.0.0.1`; URL canonico `http://localhost:8766`. Da un computer remoto mantieni aperto il tunnel durante il consenso Google e usa tale URL sul tuo computer. Aggiungi `-i /path/to/private-key` se necessario; non usare la chiave pubblica come file di identità privato.
- LAN fidata: bind sull’IP privato dell’host (oppure esplicitamente tutte le interfacce, con firewall che tenga conto di Docker); lascia vuoto `GB_PUBLIC_URL`. La pagina LAN funziona, ma OAuth va completato da localhost o da un tunnel verso la porta pubblicata raggiungibile in loopback. L’app convalida Host IP privati letterali e IP del peer diretto; rifiuta nomi DNS arbitrari. HTTP non è cifrato. Non esporre direttamente la porta 8766 a Internet.
- Reverse proxy HTTPS: scegli un nome DNS reale e un certificato TLS valido. Per un proxy nella rete host dello stesso server, usa le impostazioni qui sotto e inoltra `https://backup.example.net` verso `http://127.0.0.1:8766`. Mantieni Host originale e protocollo inoltrato, non riscrivere il callback e non collocare l’app sotto un prefisso di percorso. Un proxy in container separato richiede un IP host privato raggiungibile o una rete condivisa; il suo loopback non è l’host Docker. Un proxy remoto deve usare una route privata/VPN fidata e firewall backend limitato al proxy. Abilita redirect HTTPS e limita l’accesso amministrativo. Il browser deve raggiungere il callback OAuth. Evita di registrare le query del callback nei log.

Esempio tunnel SSH (da eseguire sul computer dopo il deploy):

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8766:127.0.0.1:8766 user@docker-host
```

Esempio `.env` HTTPS (proxy sullo stesso host):

```dotenv
GB_PUBLIC_URL=https://backup.example.net
GB_BIND=127.0.0.1
GB_PORT=8766
GB_DEFAULT_LANGUAGE=en
```

### 3. Prepara il backend archivio prima del deploy

Scegli uno o più backend per gli account che aggiungerai. Mantieni lo stesso nome del progetto Compose e tutti gli override necessari per i futuri aggiornamenti. Il form web configura la destinazione *all’interno* del container o servizio remoto; non può montare autonomamente percorsi host o NFS. Il marker di identità `.gmail-backupper-volume` impedisce di adottare l’archivio di un altro account/istanza. Non puntare mai una nuova istanza a un archivio legacy esistente.

#### 3A. Locale: volume gestito da Docker

I Compose base montano il volume nominato `archive` su `/storage/local` in entrambi i servizi. Non servono file Compose o variabili aggiuntive. In seguito scegli **Locale**, e **Directory (Locale, NFS, SFTP)** = `gmail-backup`. La directory effettiva è `/storage/local/gmail-backup` nel volume Docker. Usa `docker volume inspect` o Portainer per identificare il volume del progetto; non presumere il percorso data-root di Docker.

#### 3B. Locale: directory personalizzata sull’host Docker

Per una **nuova destinazione vuota**, crea una directory host dedicata ed esistente (esempio `/backup/custom/gmail`). Con Docker rootful senza rimappatura user namespace, il comando seguente la crea con l’identità del servizio. Non eseguirlo su un archivio esistente per cambiarne la proprietà; verifica il mapping effettivo per installazioni rootless/user namespace. Non usare permessi di scrittura per tutti.

```bash
sudo install -d -m 0700 -o 10001 -g 10001 /backup/custom/gmail
ls -ldn /backup/custom/gmail
```

Aggiungi a `.env` o alle variabili Portainer:

```dotenv
GB_ARCHIVE_PATH=/backup/custom/gmail
```

Scegli il Compose completo B (o D per storage combinato) qui sopra. Sostituisce il mount archivio in **entrambi** i servizi `app` e `worker` con questa directory host assoluta, lasciando invariato `state:/data`. Il bind usa `create_host_path: false`: un percorso mancante provoca errore invece di creare silenziosamente un’altra directory. Assicurati che il filesystem host sia montato e disponibile prima dell’avvio. Impostare solo la variabile non basta: usa il Compose completo corrispondente. Per uno stack Compose editato manualmente integra il blocco seguente nella lista `volumes` esistente di entrambi i servizi, sostituendo solo `archive:/storage/local`:

```yaml
- type: bind
      source: ${GB_ARCHIVE_PATH:?Set GB_ARCHIVE_PATH}
      target: /storage/local
      bind:
        create_host_path: false
```

In seguito scegli **Locale**, directory `gmail-backup`. L’archivio host effettivo è `/backup/custom/gmail/gmail-backup`. Gli altri account possono usare directory sorelle nello stesso mount. Conserva marker e tutti gli oggetti/metadati. Su un’installazione già popolata è una migrazione di storage, non un normale aggiornamento: vedi sezione 10; non passare a una directory vuota né eliminare il volume originario.

#### 3C. NFS / NAS

1. Abilita NFS sul NAS, crea/seleziona un export dedicato (esempio `/GmailArchive`), autorizza solo l’IP sorgente effettivo dell’host Docker, consenti lettura/scrittura su LAN/VPN fidata. Usa NFSv4 su TCP 2049; mantieni root squash. Assegna a UID/GID `10001:10001` i diritti di scrittura/attraversamento oppure mappa tutti gli utenti a un’identità NAS dedicata autorizzata. Non modificare permessi di file estranei.
2. Aggiungi queste variabili prima del deploy e seleziona il Compose completo NFS C o D qui sopra. Il driver local di Docker monta un export NFSv4 hard in entrambi i container su `/storage/nfs`; la versione minor è negoziata. Un hard mount può bloccarsi durante un guasto fino al ritorno del server.

```dotenv
GB_NFS_SERVER=nas.example.net
GB_NFS_EXPORT=/GmailArchive
```

3. Alternativa Compose manuale: aggiungi `nfs:/storage/nfs` ai mount condivisi (o entrambi i servizi) e integra questo volume nella mappa `volumes:` di primo livello, conservando `state` e `archive`:

```yaml
nfs:
    driver: local
    driver_opts:
      type: nfs
      o: "addr=192.0.2.20,nfsvers=4,rw,hard,timeo=600,retrans=2"
      device: ":/GmailArchive"
```

Sostituisci indirizzo/export di esempio. In alternativa monta NFS persistentemente su Linux, verifica con `findmnt -T /mnt/gmail-nfs` e usa un bind del mount reale in **entrambi** i servizi su `/storage/nfs` con `create_host_path: false`. Predisponi l’ordine di avvio in modo che esista il mount NFS effettivo. Non usare più di un metodo di mount NFS; l’app rifiuta il fallback non NFS. Le opzioni driver di un volume Docker esistente potrebbero non cambiare automaticamente al redeploy; ispeziona il mount reale e pianifica la migrazione se necessaria.

4. Dopo il deploy verifica il mount come in sezione 6; in seguito scegli **NFS (volume montato)**, directory `gmail-backupper` (relativa a `/storage/nfs`). Non si inseriscono password/IP NFS nella GUI.

#### 3D. SFTP

Prepara un server SSH/SFTP raggiungibile con account dedicato ristretto e parent privato scrivibile, es. `/backups` nel filesystem visibile via SFTP. Il chroot modifica la radice visibile. Il server deve supportare elenco, creazione directory, creazione/lettura/eliminazione file e `posix-rename@openssh.com` OpenSSH per la sostituzione atomica. Non serve un mount Docker; entrambi i servizi richiedono connettività in uscita. Preferisci una chiave dedicata; generala sulla macchina amministrativa fidata e installa solo la chiave pubblica sul server. Ottieni l’impronta effettiva della chiave host del server (non della chiave client) da console fidata o amministratore:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/gmail-backupper-sftp
# On the SFTP server / Sul server SFTP:
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
# From a trusted client / Da un client fidato:
sftp -P 22 -i ~/.ssh/gmail-backupper-sftp backup-user@nas.example.net
```

Verifica che la chiave negoziata corrisponda alla fingerprint ottenuta indipendentemente; non accettare alla cieca il risultato di keyscan. Usa poi questi campi della GUI:

| Campo | Esempio |
| --- | --- |
| Tipo di storage | SFTP |
| Directory (Locale, NFS, SFTP) | `/backups/gmail-backupper` (directory assoluta visibile via SFTP) |
| Server / Porta | `nas.example.net` / `22` |
| Nome utente | `backup-user` |
| Fingerprint SHA-256 della chiave host | `SHA256:...` verificata |
| Autenticazione | Password o Chiave privata |
| Password SFTP | solo per autenticazione password |
| Chiave privata OpenSSH / PEM | testo completo chiave privata (supportati Ed25519, RSA, ECDSA) |
| Passphrase della chiave (facoltativa) | solo se la chiave è cifrata |

Usa una nuova directory vuota; lascia vuoti i campi S3. Inserisci segreti solo via HTTPS o tunnel SSH. L’app verifica la chiave fissata e testa lo storage; non aggirare il controllo. Una chiave host cambiata fa parte dell’identità della destinazione e può richiedere manutenzione/migrazione per archivi popolati.

#### 3E. S3 / compatibile S3

Prepara un bucket privato e un prefisso dedicato non vuoto (esempio `gmail-backupper`), endpoint HTTPS con certificato fidato, regione di firma e credenziali dedicate. Usa una policy a privilegio minimo del provider e blocca l’accesso pubblico. Entrambi i container richiedono HTTPS/DNS in uscita. Il backend usa SigV4, indirizzamento path-style, access/secret key esplicite (nessun campo session token), list/HEAD/get/put/delete e creazione condizionale (`If-None-Match: *`). Verifica SHA-256 scaricando i byte; ETag non è un checksum. L’app non esegue cifratura client-side. Usa cifratura storage e recupero indipendente secondo necessità. Per AWS in un bucket dedicato, esempio di policy (sostituisci bucket/prefisso):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::example-gmail-archive"},
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": "arn:aws:s3:::example-gmail-archive/gmail-backupper/*"}
  ]
}
```

ListBucket a livello bucket su bucket dedicato consente a HEAD di oggetti assenti di restituire 404 anziché 403 ambiguo. Bucket condivisi o policy KMS richiedono permessi specifici del provider; non ampliare l’accesso a oggetti estranei. Object Lock o retention possono confliggere con il probe; il versioning può conservare vecchie versioni. Verifica la compatibilità anziché presumere che tutti i servizi S3 si comportino allo stesso modo.

| Campo | AWS | Servizio compatibile |
| --- | --- | --- |
| Tipo di storage | S3 / compatibile S3 | S3 / compatibile S3 |
| Endpoint HTTPS (vuoto per AWS) | vuoto | `https://s3.example.net` (solo origine HTTPS) |
| Regione | `eu-west-1` | regione di firma provider |
| Bucket | `example-gmail-archive` | bucket privato reale |
| Prefisso dedicato | `gmail-backupper` | `gmail-backupper` |
| Access key / Secret key | credenziali dedicate | credenziali dedicate |

Il campo Directory generico è ignorato per S3; usa il prefisso. Nessun path, query o credenziale nell’URL endpoint, niente HTTP o disattivazione TLS. Il wizard testa scrittura, rilettura, sostituzione ed eliminazione.

### 4. Prepara Google OAuth prima del deploy

Ogni proprietario fornisce il proprio client Google OAuth Web. Non usare mai la password Gmail nell’app.

1. Apri [Google Cloud Console](https://console.cloud.google.com/) e crea/seleziona un progetto dedicato. Abilita [Gmail API](https://console.cloud.google.com/apis/library/gmail.googleapis.com).
2. In [Google Auth Platform](https://console.cloud.google.com/auth/overview) configura Branding (nome, email supporto/contatto), Audience (External per Gmail personale; Internal solo per Workspace idoneo). In Testing aggiungi come utenti di test gli indirizzi Gmail che autorizzeranno.
3. In Data Access configura `https://www.googleapis.com/auth/gmail.modify` (scope ristretto, necessario per lettura/ripristino; necessario anche per lo spostamento facoltativo nel Cestino). Segui policy Google su consenso/verifica e Workspace.
4. In [Clients](https://console.cloud.google.com/auth/clients) crea **Web application**, non Desktop app. Aggiungi l’Authorized redirect URI esatto dall’origine scelta:

| Deploy | Authorized redirect URI |
| --- | --- |
| Locale / tunnel SSH default | `http://localhost:8766/setup/oauth/callback` |
| Esempio porta locale custom | `http://localhost:9876/setup/oauth/callback` |
| Proxy HTTPS | `https://backup.example.net/setup/oauth/callback` |

Schema, hostname, porta e path devono coincidere esattamente. Niente IP LAN non loopback o wildcard; non servono JavaScript origins per il flusso server-side. Conserva privatamente Client ID e Client secret per l’onboarding. Per app External in Testing, i refresh token con scope Gmail scadono normalmente dopo sette giorni. Segui la [guida OAuth server-side](https://developers.google.com/identity/protocols/oauth2/web-server) e [scadenza token](https://developers.google.com/identity/protocols/oauth2#expiration) di Google; `invalid_grant` può richiedere nuova autorizzazione.

### 5. Scegli file Compose e valida configurazione prima del deploy

Scegli il Compose Docker Hub completo A–D qui sopra. Salvalo come `compose.yaml` oppure incollalo nel **Web editor** di Portainer. Non selezionare Git repository o aggiungere un contesto di build. Conserva nome progetto e mount effettivi durante gli aggiornamenti. Configura le variabili delle sezioni 2–3; valida con `docker compose config --quiet` e `docker compose config --services`. Verifica i mount risolti privatamente.

### 6. Esegui il deploy una volta, poi verifica entrambi i servizi

Solo ora avvia i container. Da CLI usa il Compose solo immagine; da Portainer premi Deploy the stack. Non compilare localmente per questa installazione.

```bash
docker compose pull
docker compose up -d --no-build
docker compose ps
docker compose exec app python -c "import gmail_archive; print(gmail_archive.__version__)"
docker compose exec worker python -c "import gmail_archive; print(gmail_archive.__version__)"
```

Attendi `1.3.3` in entrambi i servizi. Health restituisce `setup required` finché l’onboarding non è completo; il worker attende. In Portainer usa la **Console** di ciascun container (shell `/bin/sh`) per i comandi dopo `exec ...`. Per il mount custom Locale o NFS selezionato ripeti il seguente test nella console di entrambi i container. Imposta `root=/storage/local` per Locale custom, oppure `root=/storage/nfs` per NFS. Controlla mountinfo e permessi; per NFS il filesystem deve essere nfs/nfs4 e server/export quelli attesi. Un probe temporaneo privato testa scrittura, rinomina, lettura e rimozione senza toccare le email.

```sh
id
root=/storage/local
# For NFS / Per NFS: root=/storage/nfs
grep " $root " /proc/self/mountinfo
ls -ldn "$root"
(
  set -eu
  umask 077
  probe=$(mktemp -d "$root/.gb-probe.XXXXXXXX")
  trap 'rm -f -- "$probe/test" "$probe/test-renamed"; rmdir -- "$probe"' EXIT
  printf 'GMAIL_BACKUPPER_STORAGE_OK\n' > "$probe/test"
  mv "$probe/test" "$probe/test-renamed"
  cat "$probe/test-renamed"
  stat -c '%u:%g %a %n' "$probe/test-renamed"
)
```

Attendi `GMAIL_BACKUPPER_STORAGE_OK`, mode 600 e UID/GID del servizio o dell’owner NAS mappato. Per Locale custom conferma anche in Docker inspect la sorgente host assoluta prevista. Se qualcosa fallisce, fermati e correggi l’infrastruttura, non i permessi di dati estranei. Per SFTP/S3 il wizard esegue il probe remoto end-to-end. Controlla i log con `docker compose logs app worker` senza esporre segreti.

### 7. Wizard di primo avvio

1. Apri l’URL canonico scelto nella sezione 2 (avvia ora il tunnel SSH se necessario). Scegli **Italiano** in alto. Recupera il codice di primo avvio monouso (non viene stampato nei log):

```bash
docker compose exec app cat /data/bootstrap-token
```

2. In **Sblocca il setup**, inserisci **Codice di configurazione**, seleziona **Continua**. In Portainer esegui `cat /data/bootstrap-token` nella console web/app. Non condividere il codice.
3. In **Amministratore**, scegli nome utente (lettere, cifre, punto, underscore o trattino) e password (12–256 caratteri). Confermala. Non esiste password di default. MFA si configura solo dopo il setup.
4. In **Account Google**, inserisci indirizzo Gmail, Client ID e Client secret preparati prima. Conferma che l’URI mostrato coincida con Google Cloud.
5. In **Destinazione del backup**, seleziona **Tipo di storage** e compila i campi della sezione 3. Per Locale/NFS inserisci una directory account relativa, non il mount host. Per SFTP/S3 usa credenziali remote e target dedicati. In **Pianificazione**, seleziona frequenza, orario e fuso orario IANA; per la frequenza settimanale o mensile seleziona anche il giorno. Lascia disattivata la sincronizzazione automatica fino a verifica riuscita.
6. Seleziona **Salva e autorizza su Google**. Concedi il consenso per l’indirizzo Gmail esatto. Mantieni browser, URL canonico e tunnel. L’app verifica state, PKCE e identità account. In **Verifica e completa**, seleziona **Etichette da sincronizzare**; Bozze, Spam e Cestino sono escluse di default. Un messaggio con qualsiasi etichetta esclusa non viene scaricato. Le copie esistenti sono conservate salvo conferma esplicita di eliminazione locale; la revisione include anche i messaggi con più etichette e Gmail resta invariato.
7. Seleziona **Verifica storage e completa configurazione**. L’app inizializza il marker di identità e testa la destinazione. In caso di errore verifica permessi, credenziali, DNS, fingerprint o TLS; non eliminare mai un archivio esistente né resettare il database per superare il probe. Accedi al termine del setup. Controlla **Panoramica** e destinazione prevista, cancellazione automatica disattivata. Il completamento del setup non dimostra l’esistenza di un backup.

### 8. MFA facoltativo dopo l’onboarding

MFA protegge l’unico amministratore web locale (e tutti gli account Gmail collegati), non Google OAuth. L’accesso con sola password rimane disponibile finché l’amministratore non abilita esplicitamente MFA. Usa origine HTTPS configurata con cookie Secure oppure localhost tramite tunnel SSH. Mantieni sincronizzati gli orologi host e telefono.

1. Accedi, apri **Sicurezza** nella barra laterale (link anche da **Impostazioni**), seleziona **Configura autenticazione a due fattori** e conferma la password amministratore.
2. Scansiona il QR generato localmente con un’app TOTP standard (es. Google Authenticator, Microsoft Authenticator), oppure inserisci la chiave mostrata manualmente. Inserisci un codice a sei cifre valido entro 10 minuti e seleziona **Attiva autenticazione a due fattori**. La chiave non viene trasmessa a servizi QR esterni.
3. Conserva in sicurezza i dieci **Codici di recupero**; ognuno è monouso, mostrato una sola volta e salvato solo come hash. Dopo l’abilitazione MFA le altre sessioni vengono revocate. Esci e accedi: prima password, poi codice dell’app o codice di recupero inutilizzato. Un codice già utilizzato nel suo intervallo temporale viene rifiutato; attendi un nuovo codice. La fase con sola password scade dopo cinque minuti e non accede ad account, download, ripristini o rotte OAuth. I ripetuti errori del secondo fattore sono limitati anche dopo riavvio. Le sessioni web hanno durata server-side di otto ore; il logout revoca la sessione corrente.
4. Per disattivare o ruotare i codici di recupero, apri **Sicurezza**, inserisci password e secondo fattore valido, scegli **Genera nuovi codici di recupero** o **Disattiva autenticazione a due fattori**. Le altre sessioni vengono revocate; i nuovi codici sostituiscono i precedenti. Conserva `web-auth.sqlite3` nel backup privato di state; la chiave TOTP è sensibile.

**Recupero locale di emergenza:** solo un amministratore autorizzato dell’host Docker con accesso al volume state privato può resettare MFA. Usa progetto Compose e override effettivi, arresta il servizio web ed esegui il comando di recupero locale; worker e archivi non vengono resettati. Disabilita esplicitamente MFA e invalida le sessioni web, non la password o i token Google. Configura nuovamente MFA dopo il login. Non eliminare il database sicurezza per aggirare MFA.

```bash
docker compose stop app
docker compose run --rm --no-deps app python -m gmail_archive.mfa reset --confirm disable-mfa
docker compose up -d app
```

### 9. Backup, gestione account e ripristino

- **Primo backup:** controlla destinazione, capacità, worker, retention disattivata e piano di recupero indipendente. Seleziona **Backup completo** in **Panoramica**. **Sincronizza ora** passa anch’esso a completo se manca una baseline. **Storico** e dettaglio operazione si aggiornano ogni quattro secondi a pagina visibile; nessuna chiamata Gmail extra per il polling. Attendi **Completato**, controlla i contatori e scarica originali rappresentativi. Esegui **Verifica integrità** (SHA-256); poi una sync incrementale manuale e un ripristino controllato. Abilita la frequenza selezionata in **Impostazioni** solo dopo verifica riuscita. Controlla il pannello **Notifiche** in alto a destra per le operazioni in errore. Il polling al minuto non equivale al push Gmail. Un avvio tardivo dopo l’ora locale prevista può accodare subito il job del giorno. Un worker serializza i job tra account; un mount NFS hard indisponibile può ritardare gli altri.
- **Account aggiuntivi:** **Account Gmail → Aggiungi account**. Usa un altro indirizzo; lascia vuoti entrambi i campi OAuth per riusare il client del primo (aggiungi utente test Google se necessario), oppure usa un client Web separato con stesso callback. Scegli directory/prefisso separato inizialmente vuoto, reinserisci credenziali SFTP/S3 se necessario e mantieni pianificazione disabilitata inizialmente. Seleziona **Aggiungi e autorizza su Google**. Controlla **Etichette**, backup completo, integrità e delta prima della pianificazione. Ogni account ha stato, token, catalogo, marker archivio, coda e pianificazione separati; il primo conserva i percorsi originali, gli aggiuntivi sotto `/data/accounts/<account-id>/`. URL per account isolano le schede; l’unico amministratore vede tutti gli account. Rimozione account e migrazione automatica non disponibili.
- **Messaggi:** consulta/cerca, vedi anteprime sanitizzate (senza script o immagini remote), scarica EML originale o allegati dopo verifica. **Ripristina su Gmail** inserisce il messaggio verificato solo se tutti gli ID originali/ripristinati noti sono assenti; un messaggio nel Cestino esiste ancora. Il ripristino non invia mail. INSERT ambiguo blocca retry automatici. **Elimina copia locale** o eliminazione multipla (max 100 selezioni) modifica solo l’archivio locale e può essere irreversibile se Gmail non ha il messaggio. Etichette disabilitate conservano copie esistenti. Le copie protette dalla pulizia Gmail non possono essere eliminate dall'applicazione, neanche in blocco o tramite pulizia delle etichette.
- **Pulizia Gmail:** nelle Impostazioni della casella, abilita esplicitamente la funzione e scegli i giorni e il massimo di messaggi per operazione. Sono richiesti due inventari completi verificati e confronto RAW/hash, età ed etichette attuali. Prima del Cestino viene registrata la protezione locale permanente. Escluse bozze, spam, Cestino, etichette protette/disabilitate e messaggi ripristinati. Gmail può svuotare automaticamente il Cestino. Disabilita la pulizia prima della manutenzione. La protezione applicativa non è WORM e non sostituisce backup indipendenti. Non effettuare downgrade dopo la prima protezione.
- **Notifiche:** X per una singola notifica oppure Elimina tutte per la casella selezionata; storico e log rimangono intatti, i nuovi errori restano visibili.
- **Sincronizzazione incrementale:** la history Gmail descrive eventi dall’ultimo checkpoint. Un record `messagesDeleted` marca l’assenza remota conservando EML. Un GET 404 viene ritentato due volte dopo gli altri recuperi. Un 404 persistente registra `REMOTE_REMOVED` solo se la history conferma la rimozione e l'EML locale atteso, non bozza/non escluso, è verificato. Copia attesa mancante/corrotta o errore ambiguo falliscono senza avanzare il cursore. Cursore history scaduto provoca full; ulteriori scansioni complete avvengono per policy etichette cambiata o intervallo default sette giorni. Non ignorare alla cieca i 404 né avanzare manualmente i checkpoint. Leggi la [documentazione sincronizzazione Gmail](https://developers.google.com/workspace/gmail/api/guides/sync). Contenuti email originali, nomi etichette e codici diagnostici non vengono tradotti.

#### Rinnova il consenso Gmail o sostituisci il client OAuth Web

Apri l'account Gmail esistente in **Impostazioni → Autorizzazione Google**. Usa **Rinnova consenso con il client attuale** anche se il token precedente è scaduto, oppure crea un nuovo client OAuth di tipo **Applicazione web** in Google Cloud Console, abilita Gmail API, configura la schermata di consenso e registra l'URI di reindirizzamento esatto mostrato dall'app (ad esempio `http://localhost:8766/setup/oauth/callback` tramite loopback/tunnel canonico, o `https://backup.example.net/setup/oauth/callback`). Inserisci entrambe le nuove credenziali e scegli **Salva nuovo client e autorizza su Google**. Seleziona lo stesso account Gmail; un indirizzo diverso va aggiunto separatamente. L'app richiede un refresh token offline e verifica l'identità Gmail prima di selezionare la nuova coppia privata. Un job in esecuzione blocca l'attivazione; i job in coda sono conservati. Nessun reset di storage, storico, etichette o dati account. Nessun riavvio richiesto. Per le installazioni gestite non usare la CLI OAuth Desktop legacy.

Conserva un backup coerente e protetto dell'intero volume state; dopo la rotazione i file delle credenziali attive sono indicati nel `config.json` dell'account e possono non coincidere con i nomi iniziali `client_secret.json` e `token.json`. Una validazione fallita prima del commit o un consenso annullato conserva la configurazione locale precedente; un errore ambiguo sul disco conserva entrambe le coppie e richiede verifica locale. Google può invalidare autonomamente le vecchie autorizzazioni: verifica una sync incrementale manuale e il recupero prima di revocare il vecchio client, controllando se altri account lo utilizzano. Non inserire segreti in Compose, log, issue pubbliche o documentazione.

### 10. Aggiornamento, backup, migrazione e troubleshooting

Per un'installazione esistente **non** cambiare storage o nome stack solo per aggiornare. Completa job attivi/in coda, disabilita temporaneamente pianificazioni, arresta i servizi e crea backup coerente ristretto di tutto state e ogni archivio. Conserva immagine/tag originale, configurazione Compose, ambiente, mount NFS/locali e dati. L’aggiornamento da 1.0.0 richiede un nuovo login; l’eventuale MFA già attivato in 1.1.0 e lo stato di sicurezza restano invariati. MFA non viene mai attivato automaticamente. Non serve wizard, reset catalogo o nuovo backup solo per aggiornare. Fissa il tag versione anziché seguire main. Esempio aggiornamento solo immagine, mantenendo progetto/configurazione e mount Compose:

```bash
docker compose stop app worker
# Take a consistent state/archive backup now / Crea ora un backup coerente state/archivi
# Set GB_IMAGE=docker.io/fdm91/gmail-backupper:1.3.3 in .env (or pin its verified digest).
docker compose config --quiet
docker compose pull
docker compose up -d --no-build
```

Per Portainer mantieni stack e mapping volumi esistenti, imposta `GB_IMAGE` a `docker.io/fdm91/gmail-backupper:1.3.3` (o al digest verificato), abilita re-pull e redeploy. Per stack gestito da Git, salva Compose/variabili, verifica i mount effettivi e preserva tutti gli override prima del detach; il detach non è direttamente reversibile. Verifica che entrambi i container usino davvero la versione scaricata, health, login e integrità archivio. Riabilita le pianificazioni dopo i controlli. Non usare mai `docker compose down -v` sui dati di produzione. Dopo la prima protezione permanente, non usare immagini precedenti come rollback: conserva tutti gli EML protetti e il corrispondente database corrente. Con MFA attivo, il downgrade a versione senza MFA rimuove quella protezione; non esporre la vecchia app come normale rollback. Usa finestra di manutenzione privata, conserva state completo e database sicurezza e ripristina il backup precedente coerente solo se necessario. Testa il recupero indipendentemente.

**Migrare volume locale popolato verso directory host:** non è automatico. Arresta entrambi i servizi, fai backup state e tutti gli archivi, identifica il volume vecchio effettivo con inspect container, copia tutto l’albero archivio inclusi marker di identità nascosti, oggetti e metadati nella nuova directory dedicata (conservando tutti i path relativi account e proprietà), confronta inventari file e SHA-256, verifica accesso UID/GID. Applica il Compose host-directory B/D e `GB_ARCHIVE_PATH` solo dopo verifica; conserva volume vecchio intatto/in sola lettura per rollback. Non modificare identità archivio, path SQLite o destinazione account per forzare l’adozione. Avvia e verifica integrità di ogni account prima di riprendere i job. Se una verifica fallisce, ripristina mount precedente con stesso stato conservato. L’import del formato legacy è un’attività diversa e non è incluso.

**Troubleshooting:**

| Sintomo | Verifica |
| --- | --- |
| Host rifiutato / OAuth LAN indisponibile | Correggi `GB_PUBLIC_URL`, Host, porta, peer fidato e callback esatto. Avvia OAuth da localhost/tunnel canonico o origine HTTPS. |
| OAuth 303 bloccato da CSP | Scarica la versione corrente verificata; origine redirect form OAuth Google consentita solo nelle rotte setup/settings pertinenti. Non disabilitare CSP o CSRF. |
| Probe storage fallisce | Ispeziona entrambi i mount, mapping UID, tipo NFS, connettività server, TLS, fingerprint SFTP fissata, permessi S3 e marker archivio. Non resettare state o eliminare marker. |
| Login/MFA fallisce | Password corretta, orologio sincronizzato, TOTP nuovo inutilizzato o recovery code; attendi rate limit. Reset locale autorizzato solo come sezione 8. |
| Backup fallisce | Controlla Storico, log worker ed errori API. Conserva dati/checkpoint; non resettare SQLite. |
| Portainer mostra versione vecchia | Scarica l'immagine fissata e ricrea entrambi i servizi; verifica ID e digest. Conserva i volumi. |

**Validazione sviluppo:** usa Python 3.13 e la suite di test, inclusi vettore RFC TOTP, replay/concorrenza, revoca sessione, recupero, isolamento account e localizzazione. L'audit sull'host di build verifica Compose e setup pulito; i test sintetici non certificano ogni provider esterno né combinazione browser/autenticatore reale. Esegui prove reali di recupero prima di fare affidamento sull’installazione.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Vedi [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [Releases](https://github.com/fdm91github/gmail-backupper/releases) e [Issues](https://github.com/fdm91github/gmail-backupper/issues). Segnala problemi di sicurezza privatamente; non allegare mai EML reali, credenziali, URL callback, cookie sessione o recovery code alle issue pubbliche.


## Portable disaster recovery

**Backup & restore** is instance-wide. Choose a dedicated backup repository on mounted local/NFS, pinned SFTP, or HTTPS S3-compatible storage, separate from every mail archive. Local selection requires explicit acknowledgement: copies on the same host/disk do not protect against its loss. Use independent external storage and restrict access; ZIPs are deliberately readable, not encrypted. Use storage encryption/access controls and an independently retained recovery record. No Gmail calls are made for these operations.

Configure a manual or daily scheduled snapshot in the Backup & restore page. Saving a destination writes and reads back a unique tiny object under probes/; it intentionally does not require delete permissions. The private state contains an independent backup-receipts/<id>.json record created before upload, with the trusted manifest digest durably recorded before COMPLETE.json. Keep these records protected and preserve the digest independently. One worker serializes backup with normal jobs; an instance-wide barrier blocks mutations during the snapshot, while read-only views remain available. SQLite's backup API captures catalog databases (including history, labels, tombstones, protected messages, requests and notification state). All available catalogued EMLs and sidecars must pass SHA-256 validation. ZIP parts are normally bounded to 128 MiB of raw content (one large message may exceed the target), each EML is original and independently readable. The repository has `.gmail-backupper-backups` and `snapshots/<id>/instance.zip`, `messages-000001.zip`, ..., `manifest.json`, `SHA256SUMS`, `COMPLETE.json`. Readback is mandatory; the completion marker is written last. No automatic snapshot deletion: plan storage capacity and independent retention. Keep the ID and manifest SHA-256 from the successful job in a separate trusted place; repository checksums alone do not authenticate an untrusted repository.

To restore, start a **new instance** with a fresh state volume and dedicated empty archive destinations. Unlock initial setup with its private bootstrap code and select disaster recovery, then enter the source storage, backup ID and independently kept manifest SHA-256, new archive storage and new administrator password. For each account the wizard uses a separate subdirectory/prefix. Restore checks every ZIP and catalog before writes; it restores exact original messages, metadata, history and account IDs without using Google. No existing instance or archive is overwritten. Failed attempts never activate a partially restored instance; inspect and preserve partial destinations, use new empty destinations/volumes for retries. Restore reads the archive parts twice; for large backups prefer the offline CLI (the HTTP request may time out at a proxy).

The snapshot deliberately excludes OAuth tokens/client secrets, storage credentials, login password hashes, sessions, MFA/recovery secrets and transient files. Re-enter storage credentials and enroll MFA again; reauthorize each original Google account with the new-client OAuth flow. Consult restored mail offline before reauthorizing. The historical schedule and cleanup preferences are recorded but schedules/cleanup stay disabled; manually reenable after checking the recovered archive. Pending requests are marked failed rather than replayed; a new full verification is required before Gmail cleanup. Restoring an older snapshot cannot recover mail that was never captured. Never use restore to replace a live archive or roll back protected copies. Snapshot schema 1 from 1.3.0 or 1.3.1 is explicitly supported by the 1.3.1 reader; unknown versions/schemas or incompatible catalogs are rejected. Validate recovery with an independent trusted digest in a fresh instance. Keep the matching 1.3.0 image for historical recovery.

Offline administrative fallback (stop both services and use only the matching image against the intended state/archives; do not run concurrently with earlier versions, which lack these barriers). Use owner-only 0600 JSON files outside the portable snapshot for normalized repository and per-account target options. The map keys are `primary` and account IDs from manifest.json. The CLI asks for a new administrator password interactively:

```sh
python -m gmail_archive.disaster_recovery --config /data/config.json --repository /run/private/repository.json backup
python -m gmail_archive.disaster_recovery --config /data/config.json --repository /run/private/repository.json restore --id BACKUP_ID --manifest-sha256 TRUSTED_SHA256 --targets /run/private/targets.json --confirm-fresh-instance
```

For local backup add `--ack-local` after `backup`. Supply the JSON files with a temporary private read-only mount only for the administrative command; no engine socket or extra privileges. Keep backup and recovery copies confidential. Do not copy a live SQLite file with ordinary cp or manually extract an unverified archive into application state.


### Uncertain Gmail INSERT reconciliation (1.3.1 candidate)

The UI and worker require repeated metadata reads plus explicit removal history or a complete bounded Spam/Trash-inclusive inventory with a valid live history boundary. A provider error, unavailable history, inventory budget exhaustion or a known present ID keeps restore disabled. An uncertain INSERT is not retried. If a prior INSERT's outcome is unknown, identify the resulting Gmail message ID through trusted account-local evidence. The following administrative command accepts only an existing message with the same account, exact original EML size and SHA-256; it records the mapping and clears the pending marker atomically without mutating Gmail. If that positive evidence cannot be obtained, keep the marker and investigate; do not clear it manually or retry blindly.

```sh
python -m gmail_archive.cli --config /data/config.json reconcile-gmail-restore SOURCE_GMAIL_ID VERIFIED_RESTORED_GMAIL_ID
```

For a secondary account add `--account-id ACCOUNT_ID`; use the canonical primary configuration and the matching image. No production data should be used in tests. The full inventory fallback is bounded to 100,000 listed IDs and a 90-second enumeration budget (individual provider calls retain their network timeout). It is conservative evidence, not a guarantee of transactional consistency with Gmail.

### Riconciliazione di un INSERT Gmail incerto

Un HTTP 404 isolato non abilita il ripristino. Se l'INSERT precedente ha esito incerto, non ritentare e non rimuovere manualmente il marker. Il comando amministrativo sopra indicato registra soltanto un ID Gmail già esistente, dello stesso account, dopo verifica di dimensione e SHA-256 dell'EML originale; non modifica Gmail. Se manca un riscontro positivo, mantenere il blocco.


### Interrupted backup publication (1.3.1 candidate)

After a crash, the worker verifies an already completed remote snapshot against its local trusted receipt and all asset hashes before marking it DONE. It never uploads again under the same ID. If verification fails or the local receipt was not finalized, status remains FAILED; preserve the repository and receipt and investigate. The following administrative command can recheck an earlier completed backup using the configured repository and its private local receipt; it performs no remote writes or deletions.

```sh
python -m gmail_archive.cli --config /data/config.json reconcile-backup BACKUP_ID
```

A bounded 30-entry UI history is not snapshot retention; independent receipts and remote snapshots are retained. The app does not automatically delete them. Pianificare lo spazio e conservare separatamente ID e SHA-256; la riconciliazione verifica senza riscrivere il backup.


### Archive crash recovery (1.3.1 candidate)

Managed EML/sidecar saves, relabels and explicit local deletions now use durable per-message intents, cleared in the same SQLite transaction as the catalog update. Recovery completes only a byte-verified intended result or abandons a completely untouched operation. A missing sidecar for a verified newly written EML can be recreated from its trusted intent without replacing an existing object. An ambiguous/partial deletion is never automatically replayed. Unknown or different existing EML bytes (including changed managed drafts) are preserved for investigation rather than overwritten; this is intentionally stricter than the previous managed behavior. Unresolved intents block snapshot publication and new archive writes. Do not remove intent records, edit the catalog, or delete orphan objects manually.

```sh
python -m gmail_archive.cli --config /data/config.json reconcile-archive
```

Add `--account-id ACCOUNT_ID` for a secondary account. The command uses the instance and account locks and does not call Gmail. Reconciliation forces new full verification cycles; protected copies remain protected. If verification fails, preserve the complete state and storage and investigate using an independent backup. These changes still require isolated fault-injection and backend integration acceptance.

Managed and legacy GUI MIME inspection is limited to 48 MiB of original EML, 512 MIME parts and nesting depth 24. Preview text and inline images have aggregate budgets. Attachment downloads decode only the selected attachment; listing computes exact sizes one attachment at a time. These GUI limits do not change original EML archiving or raw EML download limits.

If adding an account is interrupted after its pending configuration was saved, retry using the same email address and destination and a fresh Google OAuth authorization. The pending account reserves its identity and destination; the same archive UUID is reused only for that matching retry. Foreign archive markers are rejected. No partial archive is automatically deleted. GUI MIME requests are additionally limited to two concurrent inspections per web process; repeated inline images count towards a rendered image budget.

Managed Gmail cleanup requires two complete FULL scans under the same active age policy. Enabling, disabling or changing the cleanup age resets the verification epoch (including first use after upgrading from an older catalog); FULL scans are selected while the active epoch is incomplete. This does not replace an independent archive audit of archived-only EML or a verified external instance backup. Cleanup remains off by default. Gmail history reconciliation rejects malformed or backwards boundaries and ambiguous observations.

Managed worker scheduling, recovery and job claims respect the instance-wide snapshot barrier. Settings GET no longer expires credential drafts; the worker expires temporary OAuth drafts under the shared barrier while preserving all partial archive state. Pending account destinations are also reserved against ordinary settings changes and visible to the administrator without credentials. MFA reset requires an idle exclusive snapshot barrier. POST bodies are bounded by actual byte count (256 KiB) and a 15-second read deadline, independently of form parsing.

Managed archive audits and ZIP snapshots stream EMLs in bounded 1 MiB chunks while preserving exact SHA-256, byte size and sidecar checks. A failed streamed backup cannot publish COMPLETE. The dashboard and health JSON distinguish per-account sync/audit/restore from instance-wide backup state and report cleanup verification readiness. CI uses verified immutable action commit references and runs the full offline synthetic suite; it is not the image audit or a real-backend acceptance test. Runtime dependencies are version- and wheel-hash-locked for CPython 3.13 Linux/amd64. The runtime build and CI use `requirements-runtime-linux-amd64.lock` with `--require-hashes --only-binary=:all:`, verify agreement with `requirements-runtime.lock`, check the direct requirements and installed package inventory, and reject unsupported runtime platforms. Test-only dependencies are separately installed with runtime constraints and are not shipped. Other architectures require their own reviewed lock and build/scan; hashes alone do not establish publisher provenance or remove the exact-image release gate.

Development changes must follow [LanguagePolicy.md](LanguagePolicy.md) alongside [SECURITY.md](SECURITY.md) and the [release gate](security/RELEASE-GATE.md). A persistent uncatalogued Gmail 404 may be recorded as an acquisition gap only after conservative independent remote-absence reconciliation and confirmation that no archive object exists. Such runs are completed with warnings, never certify a successful complete archive, and block automatic Gmail cleanup while gaps remain. A subsequently acquired verified EML resolves its own gap; existing damaged, ambiguous or orphaned copies retain fail-closed behavior.

The authenticated sidebar offers a manual Docker Hub update check. It compares the installed application version against compatible stable Linux/amd64 tags, uses a bounded cached public HTTPS lookup, and never accesses the Docker socket or updates the installation. Account-level synchronization exclusions support sender, subject and text body with literal starts/ends/contains/equals, wildcard and timeout-isolated regex matching. Any enabled rule can exclude a new acquisition. Rules and exclusion decisions persist in the existing account catalog and are included in portable backup; changes force a full inventory reassessment. Existing EML and protections remain intact. Body rules may require fetching RAW before deciding not to persist it. Incomplete evaluation archives normally and skips matching-uncertain Gmail cleanup. The rule preview tests a manually entered sample without changes, preserves the draft and reports match, no match or an evaluation error in a dialog.
