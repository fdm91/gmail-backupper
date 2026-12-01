# Gmail Backupper

Self-hosted Gmail backup for personal use. Keep complete RFC 822 messages and attachments in storage that you control, browse them in a private web interface and recover mail that is no longer on Gmail.

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor%20on%20GitHub-%E2%9D%A4-ea4aaa?style=flat-square&logo=github)](https://github.com/sponsors/fdm91github)

**Version: `1.0.0`.** First stable source release, based on the maintainer-approved DEV5 implementation. Includes Google OAuth setup, four archive backends, independent Gmail accounts, live backup progress and verified EML backup/restore. The DEV5 commit passed 63 local tests and CI including the Docker Compose smoke test. Real Google authorization and NFS setup were completed on the maintainer installation; broader SFTP/S3 provider testing and independent real-mailbox recovery validation remain recommended. Managed automatic Gmail deletion is disabled; legacy archive import is not included. No registry image is published yet; build the containers on your Docker host. Never rely on this archive as your only recovery copy.

## Setup guide

Choose your access method and archive destination **before** the first backup. You will need a Linux Docker host, your own Google Cloud OAuth client, a private archive location, and enough free capacity to hold the complete messages including attachments. The web interface is currently in Italian; this guide includes the corresponding UI labels.

- [Docker Compose quick start](#quick-start-docker-compose)
- [Choose your browser access method](#browser-access-and-network-settings)
- [Portainer deployment](#portainer)
- [Google Cloud and OAuth credentials](#first-time-google-configuration)
- [First-run wizard](#complete-the-first-run-wizard)
- [Local storage](#option-a--local-storage)
- [NFS / NAS](#option-b--nfs--nas)
- [SFTP](#option-c--sftp)
- [S3-compatible storage](#option-d--s3--s3-compatible-storage)
- [Settings and changing destination](#change-configuration)
- [Multiple Gmail accounts](#multiple-gmail-accounts)
- [HTTPS reverse proxy](#https--reverse-proxy)
- [First backup, daily sync and troubleshooting](#daily-use)

## Quick start (Docker Compose)

Requirements: Docker Engine with Docker Compose v2, internet access to Google and a supported storage destination. The container runs as UID/GID `10001`, without root privileges or access to the Docker socket. Use a 64-bit Linux Docker host with sufficient space and memory for complete EML messages (up to 150 MiB per EML).

```bash
git clone --branch v1.0.0 https://github.com/fdm91github/gmail-backupper.git
cd gmail-backupper
docker compose up -d --build
```

Run `docker compose ps` and check that both `app` (web) and `worker` are running; the app health check reports `setup required` until configuration is complete. For the private loopback-only workflow, create the following `.env` in the checkout **before starting Compose**, or set the same values in Portainer:

```dotenv
GB_BIND=127.0.0.1
GB_PORT=8766
```

If you already started the stack, apply changed environment settings with `docker compose up -d --build`. Do not delete the named volumes.

### Browser access and network settings

| Access method | Environment | URL to authorize Google at | Notes |
| --- | --- | --- | --- |
| Local browser on Docker host | `GB_BIND=127.0.0.1`, unset `GB_PUBLIC_URL` | `http://localhost:8766` | No public listener. |
| Remote computer over SSH tunnel | Same as local | `http://localhost:8766` on your computer | Keep the SSH session open throughout authorization. |
| Trusted LAN | `GB_BIND` set to the host LAN IP (or default all interfaces), unset `GB_PUBLIC_URL` | localhost via tunnel or host browser | The initial LAN page directs you to the canonical OAuth origin. After setup the LAN IP works for daily use. A tunnel to remote loopback requires a loopback-accessible published port. |
| HTTPS reverse proxy | `GB_PUBLIC_URL=https://backup.example.net`, restricted backend binding | `https://backup.example.net` | Set this before setup and register the HTTPS callback in Google Cloud. |

| Variable | Default | Purpose |
| --- | --- | --- |
| `GB_BIND` | `0.0.0.0` | Host interface for Docker's published port, not the container's internal bind. |
| `GB_PORT` | `8766` | Host port and automatic localhost OAuth port; container HTTP port remains 8766. |
| `GB_PUBLIC_URL` | unset | Canonical origin, no path or query; explicit mode validates Host strictly. |
| `GB_IMAGE` | `gmail-backupper:1.0.0` | Image-only Compose variant only; supply an image you built/trust. |

Open **http://DOCKER-HOST-PRIVATE-IP:8766** from your local network, or **http://localhost:8766** on the Docker host. The default port publication is `0.0.0.0:8766`; automatic LAN mode accepts literal private-network IPs and localhost on the published port, and checks the direct peer address. It does not accept arbitrary DNS Host headers. These application checks are defense in depth, not a substitute for a firewall. Restrict access to your trusted LAN/VPN using a Docker-aware host firewall, or set `GB_BIND` to the host's LAN IP. Never forward the unencrypted port to the Internet. HTTP exposes passwords and session cookies to network observers; prefer HTTPS.

**Initial Google authorization:** Google Web OAuth does not accept raw non-loopback IP addresses in redirect URIs, even over HTTPS. The LAN landing page explains how to open the setup wizard at the canonical OAuth origin. With the default configuration, authorize from `http://localhost:8766` on the Docker host or through an SSH tunnel from your computer. Once setup is complete, the normal dashboard and backup settings work directly on the LAN IP. The same canonical origin is needed for Google reauthorization. Alternatively use a valid HTTPS domain with a trusted reverse proxy.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8766:127.0.0.1:8766 user@docker-host
```

Retrieve the randomly generated, one-time setup code (only needed before the initial setup):

```bash
docker compose exec app cat /data/bootstrap-token
```

Open the canonical URL in the browser on your own computer, then enter the code. On Windows, OpenSSH (`ssh.exe`) supports the same tunnel syntax; add `-i` with the path to your private key if needed. If local port 8766 is occupied, choose a different published port and matching OAuth origin before setup. Do not share the bootstrap code. There is no default password or required `.env`/JSON edit for the default deployment. The worker waits until setup succeeds. The `state` and `archive` Docker volumes persist independently of container restarts.

### Portainer

Use a Docker Standalone environment. Under **Stacks -> Add stack -> Git repository**, enter:

| Field | Value |
| --- | --- |
| Repository URL | `https://github.com/fdm91github/gmail-backupper.git` |
| Repository reference | `refs/tags/v1.0.0` (recommended stable source) |
| Compose path | `compose.yaml` |

Choose a stack name you will keep for upgrades, because the default named volumes are scoped to that Compose project. Enter any required environment variables in the stack's Environment variables area. For NFS select `compose.yaml` as the primary Compose file and `compose.nfs.yaml` as an additional Compose path if supported; set the NFS variables described below before deploying. For a manually pasted stack, add the NFS mounts to both service definitions instead.

Deploy the stack where build-from-Git is supported. If your Portainer endpoint cannot execute `build:`, build the image on the target Docker host using `docker compose build app worker`, then use `compose.portainer.yaml` instead, with `GB_IMAGE=gmail-backupper:1.0.0`. You can also use a prebuilt image that you control. No GHCR release image is available yet. Do not use a remote build path that Portainer cannot access. Use [Portainer's stack documentation](https://docs.portainer.io/user/docker/stacks/add) and [remote build limitation](https://docs.portainer.io/faqs/known-issues/docker-compose-files-including-build-steps-fail) as needed.

If an earlier development snapshot failed to build with exit code 9 during `groupadd` or `useradd`, retry deployment from the updated `main` branch (or pull the latest Git revision for an existing stack and rebuild). Debian already has a system account named `backup`; the corrected image uses `gmailbackupper` and keeps UID/GID `10001:10001`. Do not delete persistent volumes or change host permissions to resolve this build error. A fresh Compose smoke test is covered by CI; verify your own Portainer endpoint's build/redeploy behavior.

**LAN access from Portainer:** leave `GB_PUBLIC_URL` unset or empty for automatic LAN mode. Leave `GB_BIND` unset for all IPv4 interfaces, or specify the target host's LAN IP. If upgrading from dev2, remove any explicit `GB_BIND=127.0.0.1` or `GB_PUBLIC_URL=http://localhost:8766` overrides when you want LAN mode. Pull and redeploy the Git stack so that the corrected image and port mapping are applied. If access is still refused, inspect the app container status, logs and published port, and verify your firewall. No volume deletion is required. The initial LAN page is reachable before OAuth; complete authorization via the canonical localhost/tunnel URL or an explicitly configured HTTPS domain.

After deployment, inspect **Containers** and open the web container (Compose service `app`, or the equivalent web service if you renamed it). Select **Console**, choose `/bin/sh`, connect and run `cat /data/bootstrap-token`. Do not look for the token in container logs. Check the worker separately. If your stack uses a locally built image, pulling the Git revision alone is not sufficient: verify that the image was rebuilt on the target Docker engine and the two containers recreated with it. For image-only deployments, rebuild or pull the intended image and redeploy. Keep the existing named volumes.

Verify the running version in the web console:

```sh
python -c "import gmail_archive; print(gmail_archive.__version__)"
```

## First-time Google configuration

Each installation uses its owner's OAuth credentials. There is no shared OAuth client and the app never asks for your Google password.

1. Sign in to [Google Cloud Console](https://console.cloud.google.com/) and create or select a project dedicated to your backup application.
2. Open [API Library](https://console.cloud.google.com/apis/library/gmail.googleapis.com), select the correct project and enable **Gmail API**.
3. Open [Google Auth Platform](https://console.cloud.google.com/auth/overview). If it is not configured, start configuration. Under **Branding**, enter an application name and support/contact email that you control. Under **Audience**, choose External for a personal Gmail account; Internal is only available to eligible Workspace organizations. In Testing mode add the Gmail account you will actually authorize as a test user.
4. Under **Data Access**, configure the Gmail scope `https://www.googleapis.com/auth/gmail.modify`. It is a restricted scope; it supports message retrieval and restore. Managed automatic Gmail deletion is disabled even though the OAuth scope permits modification. Follow Google's consent, verification and Workspace administrator policies for your use case.
5. Under [Clients](https://console.cloud.google.com/auth/clients), create an OAuth client of type **Web application**, not Desktop app. Enter an application name, then add the exact **Authorized redirect URI** shown in the Gmail Backupper wizard. This is a server-side flow, so no Authorized JavaScript origins are required for Gmail Backupper.

   | Deployment | Authorized redirect URI example |
   | --- | --- |
   | Default local or tunneled | `http://localhost:8766/setup/oauth/callback` |
   | Custom localhost port | `http://localhost:9876/setup/oauth/callback` |
   | HTTPS proxy | `https://backup.example.net/setup/oauth/callback` |

   These are examples: match your wizard exactly, including scheme, hostname, port and path. Do not register a raw non-loopback LAN IP or use a wildcard. Google allows HTTP for localhost, not general remote hosts.
6. Copy the generated **Client ID** and **Client secret** into your password manager at creation time. Enter them only in your private Gmail Backupper wizard. Never commit the credentials or share screenshots of them.

For a personal external app in Testing, a refresh token covering Gmail scopes normally expires after seven days. A failed refresh or `invalid_grant` may require reauthorization. Review the publishing/verification requirements before changing the audience or publishing status. Do not assume publishing grants approval to all users. See [Google's server-side OAuth guide](https://developers.google.com/identity/protocols/oauth2/web-server) and [token expiration](https://developers.google.com/identity/protocols/oauth2#expiration).

### Complete the first-run wizard

Prepare the selected storage using the next section before submitting the form.

1. Open the **canonical OAuth URL** from the access table. Retrieve the one-time setup code with `docker compose exec app cat /data/bootstrap-token` or the Portainer console. Enter it under **Sblocca il setup** (Unlock setup) and select **Continua**.
2. Choose a web administrator name (letters, digits, dot, underscore or hyphen) and password (12–256 characters). Confirm the password.
3. Under **Account Google**, enter your Gmail address, the Client ID and Client secret. Verify the callback shown on the page matches your Google client.
4. Under **Destinazione del backup**, choose **Locale**, **NFS (volume montato)**, **SFTP** or **S3 / compatibile S3** and fill in only the fields for that destination. Use the examples below. Choose a dedicated initially empty location; an existing unrelated archive cannot be adopted.
5. Under **Pianificazione**, set the daily time (e.g. `03:45`), an IANA timezone (e.g. `Europe/Rome` or `America/New_York`), and leave **Abilita la sincronizzazione automatica giornaliera** unchecked until the first manual backup and integrity check succeed.
6. Select **Salva e autorizza su Google** (Save and authorize). Complete Google's consent with the same account. Do not switch browsers, change the instance hostname or close the SSH tunnel during this flow. The application validates account identity, state and PKCE before accepting authorization.
7. On **Verifica e completa**, choose the labels to back up. Spam, Trash and Draft are initially unchecked. A message with any disabled label is excluded even if another label is enabled. Existing backups are not automatically removed by label changes.
8. Select **Verifica storage e completa configurazione**. The app creates or validates the archive marker and probes write, read-back, replacement and deletion of a random temporary object. On a failure, correct the destination or permissions in the wizard and retry. Do not delete an existing archive to resolve a probe error.
9. Log in using the web administrator credentials. Confirm the dashboard shows the intended backend and retention disabled, then follow the first-backup checklist under Daily use. Google authorization and storage setup do not by themselves prove that a backup exists.

## Choose storage in the web interface

| Backend | Configuration in the wizard / Settings | Infrastructure prerequisite |
| --- | --- | --- |
| Local | Relative archive directory (e.g. `gmail-backup`) | Default named Docker volume at `/storage/local` |
| NFS | Relative directory in the mounted export | NFS mounted at `/storage/nfs` in both containers |
| SFTP | Host, port, user, remote directory, trusted host-key SHA-256 fingerprint, password or private key/passphrase | Accessible SFTP server supporting OpenSSH `posix-rename` |
| S3 / compatible | HTTPS endpoint (blank for AWS), region, private bucket, dedicated prefix, access key, secret key | Accessible HTTPS endpoint, permission to list/get/put/delete archive objects |

In all modes, the local `state` volume at `/data` holds SQLite, credentials and settings. The archive backend holds the EML and JSON metadata, not the live SQLite catalog. Back up both independently. Each archive uses its own `.gmail-backupper-volume` identity marker. Never share a destination among independent instances. Do not use a symlink, an existing legacy archive, a root directory or an empty S3 prefix. Directory components must use letters, numbers, dots, underscores or hyphens; no `..` traversal. A relative directory such as `gmail-backup` or `archives/personal` works for Local and NFS. The UI can create the dedicated folder where permissions allow it.

### Option A — Local storage

**Default Docker-managed volume (simplest):** start the standard Compose stack. Both services already mount `archive:/storage/local`. In the wizard set:

| Field | Example |
| --- | --- |
| Tipo di storage | Locale |
| Directory | `gmail-backup` |

The archive is stored at `/storage/local/gmail-backup` in each container, inside the Docker volume. No other storage fields are required. Use `docker volume ls` and inspect the app container's mounts in Portainer to identify the actual project-scoped volume. Do not rely on a hard-coded Docker data-root on the host.

**Alternative: dedicated host folder.** Before first setup, create a new folder on a Linux host with rootful Docker (adjust ownership mapping for rootless/user-namespace installations):

```sh
sudo install -d -m 0700 -o 10001 -g 10001 /srv/gmail-backupper/archive
```

In the shared `x-service` Compose definition, replace only the archive mount with:

```yaml
  volumes:
    - state:/data
    - /srv/gmail-backupper/archive:/storage/local
```

Or apply the same bind mount to both `app` and `worker` in an override file. Preserve the existing `state` mapping. Validate the Compose configuration and redeploy before first setup. In the UI choose Locale and `gmail-backup`; the effective host path is `/srv/gmail-backupper/archive/gmail-backup`. Do not change a populated volume mapping without migrating and verifying the data. Use a dedicated filesystem with sufficient free space and inodes.

### Option B — NFS / NAS

The application cannot mount NFS itself: configure the export on your NAS and mount it with Docker or the Linux host before selecting NFS in the GUI.

**1. NAS preparation**

- Enable NFS and create or select a dedicated export (example `/GmailArchive`).
- Authorize the Docker host's actual source IP only (example `192.0.2.10`); read/write access. Restrict NFS to a trusted LAN or VPN. Keep root squash enabled.
- The process in the provided image runs as UID/GID `10001:10001`. Give that identity permission to traverse/write the export, or configure the NAS's all-user squash / anonymous UID and GID to a dedicated storage owner with access. Use your NAS's supported mapping settings; do not make a personal share world writable or use `no_root_squash`.
- Choose a fresh subdirectory for this instance, separate from any old backup. Confirm capacity and any server-side quotas. NFSv4 on TCP 2049 is the standard example here; adapt network rules to your server.

**2. Docker Compose with the bundled NFS override**

From the repository directory, set the two values in `.env` alongside your existing environment:

```dotenv
GB_NFS_SERVER=nas.example.net
GB_NFS_EXPORT=/GmailArchive
```

Then run:

```sh
docker compose -f compose.yaml -f compose.nfs.yaml config --quiet
docker compose -f compose.yaml -f compose.nfs.yaml up -d --build
```

The override uses Docker's local driver with an NFSv4 hard mount and attaches the same volume at `/storage/nfs` in both services. Keep the same Compose project name and the same set of `-f` files in later updates. NFS minor version is negotiated by the client and server unless explicitly pinned.

**3. Portainer / manual Compose alternative**

For a Git stack use `compose.yaml` plus the additional path `compose.nfs.yaml` if supported, with the two environment variables above. For an image-only stack use `compose.portainer.yaml` as the primary file and the NFS override. For a manually edited stack, append the following to the existing shared service volume list (or to both service definitions):

```yaml
    - nfs:/storage/nfs
```

Merge the following into the existing top-level `volumes:` mapping; retain `state` and `archive`:

```yaml
  nfs:
    driver: local
    driver_opts:
      type: nfs
      o: "addr=192.0.2.20,nfsvers=4,rw,hard,timeo=600,retrans=2"
      device: ":/GmailArchive"
```

Replace the documentation-only IP and example export with your NAS values. Use only one mount approach. Existing Docker volume driver options may not change when a stack is edited; inspect the effective mount rather than assuming a redeploy changed it. If necessary plan a new correctly configured volume, preserving the old data.

**4. Alternative: host-mounted NFS**

If you already mount NFS on Linux, first check the host's mount:

```sh
findmnt -T /mnt/gmail-nfs
```

Ensure it reports a real `nfs` or `nfs4` filesystem with the intended export. Bind that directory into both services instead of defining a Docker NFS volume:

```yaml
    - /mnt/gmail-nfs:/storage/nfs
```

Configure host mount persistence and startup ordering so the NFS export is present before containers start. Do not allow Docker to treat an unmounted local directory as the archive. The application checks filesystem type and archive identity and refuses a local fallback.

**5. Verify the mount from both containers**

Use `docker compose exec app sh` and `docker compose exec worker sh` (include the same `-f` arguments as deployment), or connect to each service's console in Portainer. As the existing non-root user:

```sh
id
grep ' /storage/nfs ' /proc/self/mountinfo
ls -ldn /storage/nfs
(
  set -eu
  umask 077
  probe=$(mktemp -d /storage/nfs/.gb-probe.XXXXXXXX)
  trap 'rm -f -- "$probe/test" "$probe/test-renamed"; rmdir -- "$probe"' EXIT
  printf 'GMAIL_BACKUPPER_NFS_OK\n' > "$probe/test"
  mv "$probe/test" "$probe/test-renamed"
  cat "$probe/test-renamed"
  stat -c '%u:%g %a %n' "$probe/test-renamed"
)
```

Expect `GMAIL_BACKUPPER_NFS_OK`, the configured storage owner's UID/GID (which may be the NAS's mapped identity), and mode 600. The mountinfo line must show the expected NFS server/export. This temporary test does not alter existing archive contents. Fix export authorization/mapping on the NAS if denied; do not change unrelated files' permissions. Hard mounts can block during an outage until the server returns.

**6. Wizard fields**

| Field | Example |
| --- | --- |
| Tipo di storage | NFS (volume montato) |
| Directory | `gmail-backupper` |

The effective destination is `/storage/nfs/gmail-backupper`, corresponding to `GmailArchive/gmail-backupper` on the NAS. Do not enter the NAS IP, export string, host mount path or `/storage/nfs` in the Directory field. No NFS password is entered in the GUI. Select **Verifica storage e completa configurazione** during setup, or verify and save in Settings before any job has run.

### Option C — SFTP

Use an existing SSH/SFTP server that is reachable from **both** containers. No Docker archive mount or SSH agent forwarding is needed. The server must allow SFTP listing, directory creation, file creation/read/delete and OpenSSH POSIX atomic rename (`posix-rename@openssh.com`). Prefer a restricted, dedicated account and a key.

1. On the remote server, create a dedicated account and writable private parent directory (e.g. `/backups` inside its SFTP-visible filesystem). A chrooted account sees paths relative to its own SFTP root. Use your server's supported user-management tools; do not give the account root privileges or access to unrelated backups.
2. For key-based authentication, generate a dedicated key on a trusted administration machine, for example `ssh-keygen -t ed25519 -f ~/.ssh/gmail-backupper-sftp`. Install only its **public** key on the server for the dedicated account. Keep the private key in a password manager or a protected file. The app supports Ed25519, RSA and ECDSA private keys and an optional passphrase.
3. Obtain the actual **server host key** fingerprint from the server console or administrator, e.g.:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

   Use the SHA256 fingerprint of the host key actually negotiated by the server, not the fingerprint of your client authentication key. If the server publishes several keys, confirm which one the client negotiates. Verify via a trusted channel rather than accepting an unverified keyscan result.
4. Confirm the SFTP account can reach the intended path and that the server permits atomic replacement. A preliminary check from a trusted host is `sftp -P 22 backup-user@nas.example.net` (or add `-i ~/.ssh/gmail-backupper-sftp` for a key). Verify the host key before connecting. The application performs its own pinned-key verification and storage probe.

| Wizard field | Example / value |
| --- | --- |
| Tipo di storage | SFTP |
| Directory | `/backups/gmail-backupper` (absolute SFTP-visible path) |
| Server | `nas.example.net` (hostname or IP, no URL scheme) |
| Porta | `22` (or actual SSH port) |
| Nome utente | `backup-user` |
| Fingerprint SHA-256 della chiave host | Verified `SHA256:...` host fingerprint |
| Autenticazione | Password or key |
| Password | Only for password authentication |
| Chiave privata | Complete private-key text, including header/footer, only for key authentication |
| Passphrase della chiave | Key passphrase if encrypted; otherwise blank |

Leave the S3 fields empty. The directory must be initially empty or belong to this same archive. The SFTP endpoint requires no public exposure of Gmail Backupper. Prefer HTTPS or the SSH tunnel for the UI so the SFTP credentials are not transmitted over plain LAN HTTP. Do not disable host verification on an error. For a changed host key, verify the rotation independently; the current destination identity includes the fingerprint, so an already populated archive may require an explicit migration/maintenance procedure.

### Option D — S3 / S3-compatible storage

Use AWS S3 or a compatible HTTPS object service. The current backend uses SigV4, path-style addressing, explicit access/secret credentials, and conditional object creation. There is no mount; both services need outbound HTTPS/DNS access. Compatibility is not guaranteed for every provider.

1. Create a **private** bucket dedicated to this backup, in the chosen region. Block public access. Use server-side encryption and an independent recovery policy as appropriate; the application does not encrypt EML content client-side.
2. Select a unique non-empty prefix (e.g. `gmail-backupper`) which has no existing objects. Create a dedicated service identity/access key. Do not use AWS account root credentials or unrestricted administrator keys.
3. Allow listing, reading (including HEAD), writing and deleting the test/archive objects. A simple AWS IAM policy for an isolated dedicated bucket is below; replace `example-gmail-archive` and `gmail-backupper` with your own bucket/prefix. Bucket-level listing is intentionally allowed on the dedicated bucket so that HEAD of an absent object can return 404 rather than an ambiguous 403. The identity can read/write/delete objects only under the archive prefix. A shared bucket may require provider-specific policy design; test missing-object behavior and do not widen access to unrelated objects.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::example-gmail-archive"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::example-gmail-archive/gmail-backupper/*"
    }
  ]
}
```

   A custom KMS key or restrictive bucket policy can require additional permissions. Follow your provider's least-privilege guidance. The current UI has no session-token field; use credentials supported by the backend. Do not expose keys in logs, shell history or issue reports.
4. Fill in the S3 details in the wizard:

| Field | AWS example | Compatible service example |
| --- | --- | --- |
| Tipo di storage | S3 / compatibile S3 | S3 / compatibile S3 |
| Endpoint HTTPS | Empty | `https://s3.example.net` (provider's HTTPS origin) |
| Regione | `eu-west-1` | Provider's required signing region |
| Bucket | `example-gmail-archive` | Actual private bucket |
| Prefisso dedicato | `gmail-backupper` | `gmail-backupper` |
| Access key | Dedicated key | Dedicated key |
| Secret key | Dedicated secret | Dedicated secret |

   The endpoint must not contain a bucket path, query, credentials or fragment. The generic Directory field is ignored for S3; use the S3 prefix field. A valid trusted TLS certificate is required; HTTP and disabled certificate verification are not supported.
5. Complete setup or save Settings. The service must support `PutObject` with `If-None-Match: *`, normal replacement, read-back and delete, plus list and HEAD. Object Lock or retention rules can conflict with the write/delete probe; choose a compatible writable primary prefix and keep immutable independent backups separately. Bucket versioning can retain old object versions even after logical deletion. The application downloads bytes for SHA-256 verification; an S3 ETag is not treated as a checksum.

### Change configuration

Open **Impostazioni** (Settings) in the sidebar. Storage credentials, path, backend and daily schedule are validated in the GUI. A destination can change only while there are no catalog messages, run records or queued/running jobs. Even a failed audit or synchronization can create a run record, so choose the backend first. After that, credential rotation and schedule changes on the same archive are allowed; automatic migration is not implemented. Existing data is never copied or discarded implicitly. Blank credential fields keep existing secrets for the same target. Wait for active jobs to finish before changes.

### HTTPS / reverse proxy

For a fresh deployment with Nginx or Nginx Proxy Manager, use a real DNS name you control and a valid TLS certificate. Example when the proxy runs directly on the same host:

```dotenv
GB_PUBLIC_URL=https://backup.example.net
GB_BIND=127.0.0.1
GB_PORT=8766
```

Configure your proxy host to forward HTTPS requests for `backup.example.net` to HTTP `127.0.0.1:8766` (only if the proxy runs in the host network). Preserve the original Host header and forward the original protocol; do not rewrite the OAuth callback or put the app under a path prefix. In a separate proxy container, loopback means that container itself: use a restricted shared Docker network and the service name/port 8766, or a reachable private host IP and firewall permitting only the proxy. For a remote reverse proxy, use a trusted VPN/private route. Configure Force SSL and restrict access to authorized users/network; the callback must remain reachable by your browser after Google consent. Do not expose raw port 8766 to the Internet. Avoid logging OAuth query strings and never publish callback URLs, cookies or secrets.

In Google Cloud add `https://backup.example.net/setup/oauth/callback`, then visit `https://backup.example.net` for setup. Do not open the backend by IP after enabling explicit Host validation. If changing an already configured instance's origin, review the stored OAuth callback and Secure cookie configuration; a redeploy alone is not a validated origin migration.

The default LAN mode uses a loopback OAuth URL and accepts private IPs for ordinary use. To keep the service loopback-only, set `GB_BIND=127.0.0.1`. To use a controlled HTTPS reverse proxy, set `GB_PUBLIC_URL` to the exact HTTPS origin before setup (e.g. `https://backup.example.net`), preserve that Host header, and keep the backend reachable only from the proxy. Explicit `GB_PUBLIC_URL` retains strict Host validation (automatic LAN mode is disabled). Set `GB_BIND=127.0.0.1` for a proxy running directly on the Docker host, or use a restricted backend network for a containerized proxy. Register the corresponding `/setup/oauth/callback` URI in Google Cloud. If you need a different published port in automatic LAN mode, set `GB_PORT`; the default localhost OAuth URL uses that port. With an explicit origin, set the exact public URL separately. Set `GB_BIND` only if you understand the network exposure; never expose the raw HTTP port publicly. Secure session cookies are enabled for an HTTPS instance. Do not change the instance origin on an already configured test installation without reviewing its OAuth and cookie settings.

## Multiple Gmail accounts

Version 1.0.0 allows one installation to back up multiple Gmail accounts under a **single trusted web administrator**. This is not a multi-user or multi-tenant service: that administrator can view every connected account.

1. Complete initial setup for the first account. Existing DEV4 installations retain their original config, SQLite, OAuth token and archive; no data migration or reset is required.
2. Open **Account Gmail** in the sidebar, then **Aggiungi account** (Add account).
3. Enter the new Gmail address. Leave both OAuth credential fields blank to reuse the first account's Web OAuth client, or enter a separate Client ID and secret. When reusing a client in Testing mode, add the new Gmail address as a test user in the same Google Cloud project. The callback remains the instance's exact `/setup/oauth/callback`; no new redirect URI is required for each account.
4. Choose Local, NFS, SFTP or S3 and a fresh, separate directory or prefix. The form suggests a sibling destination. Replace it with a meaningful unused name if desired. For SFTP/S3 enter storage credentials again and ensure they authorize that destination; do not assume permissions limited to the first account's prefix apply to the second. Nested or overlapping destinations on the same recognized backend are refused, and the archive identity marker protects against adopting another archive.
5. Choose the new account's schedule and timezone. Keep automatic sync disabled initially. Select **Aggiungi e autorizza su Google**, consent using the new account, and return to Gmail Backupper. The app checks account identity, probes storage and publishes the new configuration only after successful initialization.
6. Review **Etichette** for the selected account. Spam, Trash and Draft are excluded initially. Start **Backup completo**, verify the result and run **Verifica integrità** before enabling its daily schedule.
7. Use **Account Gmail** or **Cambia account** to open each archive. The selected account is explicit in the URL; separate browser tabs remain scoped to their respective accounts. Dashboard, messages, labels, history, downloads, restore and settings all operate on that account. Reauthorization uses the same canonical callback and updates only that account's token.

Each account has independent state, database, OAuth credentials, archive identity, label filters, history cursor, job queue and schedule. The first account stays in the original `/data` paths; additional accounts are stored under `/data/accounts/<account-id>/`. Back up the entire state volume and every configured archive destination consistently. Do not copy one account's SQLite or token into another.

The worker processes jobs sequentially across accounts; overlapping schedule times may cause jobs to wait. An unavailable hard-mounted NFS export can delay the shared worker. To stop automated backups for an account, disable its schedule in Settings. Account removal and automatic archive migration are not implemented. Do not delete account directories by hand.

## Daily use

### First backup checklist

- Check the web and worker containers are running, the wizard is finished, the intended backend is shown, and retention is disabled.
- Confirm the destination has capacity and a verified independent recovery plan. Do not initialize a new instance on an existing legacy archive. If you are replacing another backup installation, preserve its database, EML and credentials privately, suspend any legacy retention during the transition, and keep the old archive until migration and restore are verified. No legacy importer is included.
- Select **Backup completo** (Full backup) to request the initial complete inventory. It enumerates Gmail messages and applies the configured label policy; it cannot recover mail that was already permanently removed from Gmail. **Sincronizza ora** (Sync now) also falls back to FULL when there is no usable baseline.
- Open **Storico** (Sync history), monitor progress and wait for SUCCESS with no errors. Check the archive count, download representative EMLs and run **Verifica integrità** (Verify integrity). An empty archive cannot pass a meaningful audit.
- After a successful backup and integrity check, enable the daily schedule in **Impostazioni** (Settings). The configured time is local to the selected IANA timezone. The worker can queue that day's job after the chosen time if the service starts late; enabling scheduling after the time can therefore cause a run immediately. No overlapping sync jobs are intended.
- Protect `/data` and the archive together in a consistent independent backup, and test recovery using a disposable account/instance. The primary archive alone is not a disaster recovery plan.

### FULL, incremental sync and disappearing Gmail messages

After the first successful FULL, ordinary sync uses Gmail's history cursor to read changes since the last completed run, not only changes during the current job. A FULL is also selected for stale/missing cursor, a changed label policy/catalog, or a full scan older than the default seven-day interval. See [Google's Gmail synchronization guide](https://developers.google.com/workspace/gmail/api/guides/sync).

| Event | Behavior in 1.0.0 |
| --- | --- |
| `messagesDeleted` history record | Mark an existing catalog entry as no longer remote; preserve the archived EML. |
| `messages.get` returns HTTP 404 for an expected archived, non-draft, non-excluded message with intact EML and metadata | Log `REMOTE_REMOVED`, keep the copy and allow the run to continue. |
| Message GET 404 without a verified eligible local copy | Log `GMAIL_MISSING` and fail the run; do not advance the history cursor. |
| Network, permission, quota or server error that remains after applicable retries | Record an error and fail the run without advancing the cursor. |
| `history.list` returns 404 for an expired/unusable history ID | Automatically perform a FULL scan. |

A Gmail message can disappear between list/history and GET; a historical event can be processed many hours after it happened. Gmail's own Trash/Spam expiration, another authorized client or a previously executed retention action may be involved. A 404 is not proof of a person deleting a message at the scheduled hour. Never blanket-ignore missing messages or manually advance the cursor. If a repeat failure occurs, inspect the event code, local copy integrity and Gmail API response; preserve the archive. The verified-copy race/replay and missing/corrupt-copy cases have regression tests in `tests/test_archive.py`. A real mailbox can still produce errors.

### Live status and recovery

The overview (**Panoramica**), history (**Storico**) and operation detail update automatically every four seconds while the page is visible. Only the server-rendered status regions change; no page navigation or Gmail API request is needed. The data comes from the local catalog and shows committed progress, not an estimated percentage. If the connection fails, the page keeps the last displayed values and retries; if the session expires, sign in again. JavaScript is restricted to the same origin on these pages; email previews still block scripts and remote resources.


- **Panoramica:** start a manual sync (Sincronizza ora), a full backup (Backup completo), or an integrity check (Verifica integrità); monitor the worker's results.
- **Messaggi:** browse/search archived mail; view sanitized HTML, download the verified original EML or individual attachments. Remote images and scripts are blocked in previews. Restore a verified EML to Gmail only if the original and known restored IDs no longer exist there (a message in Gmail Trash still exists). Restoring inserts into your mailbox; it does not send mail. An ambiguous INSERT blocks retries until manually reconciled.
- **Etichette:** toggle filters. A disabled label excludes a new download even if other labels are enabled. Existing archived copies are retained when a label is turned off; explicit local deletion remains available. This is intentionally non-destructive.
- **Storico:** check run status/errors and event history. Local batch deletion is limited to 100 selections per request. A confirmed local deletion can be irreversible if Gmail no longer has the message.
- **Impostazioni:** test/update storage, schedule and renew Google authorization.

Gmail retention is disabled in managed installations in 1.0.0; no automatic Gmail trash is permitted. Validate independent backup and recovery before relying on the installation. A local deletion is different from deletion in Gmail.

## Persistence, updates and troubleshooting

If the first-run form or Google reauthorization returns a 303 redirect but Chromium blocks navigation because of `form-action 'self'`, update to version 1.0.0 or later and rebuild the existing containers without deleting volumes. The OAuth setup and settings pages allow the exact Google authorization origin `https://accounts.google.com`; other dashboard forms retain same-origin restrictions. A maintainer has completed the wizard using HTTPS; live reauthorization and additional browser/provider combinations still require validation.

Keep both volumes: `state` contains SQLite, credentials and settings; archive storage holds one EML plus JSON metadata per message. Labels are logical catalog views in the portable format; no hardlinks are required. Back up the entire state and archive consistently while the worker is stopped, with restricted access and an independent restore test. Credentials are stored in the private state volume (0600 files), not encrypted by the app; protect it with host/storage encryption and permissions as needed. Do not use `docker compose down -v` on an instance containing backups. Do not point a new instance at an existing archive or the legacy filesystem layout. Legacy import/migration is not available in 1.0.0.

For an existing deployment, after disabling automatic schedules, backing up the complete state volume and all account archives and waiting for every active or queued job to finish:

```bash
docker compose down
git fetch --tags origin
git checkout --detach v1.0.0
docker compose up -d --build
```

Pin the desired stable version tag instead of tracking `main` and follow that release's upgrade notes. For upgrades from DEV4/DEV5 keep the same Compose project, state volume, all archive mounts and environment settings. No wizard or catalog reset is required. Re-enable schedules after checking both services' versions, the dashboard and archive integrity. Preserve the previous commit/image and consistent state/archive backup for rollback. Check status and logs with `docker compose ps` and `docker compose logs app worker`. Do not post private email data, credentials, bootstrap codes or OAuth callback URLs to public issues. If a setup probe fails, check server reachability, credentials, certificate/host-key trust, archive identity and permissions. Do not bypass identity or integrity checks. An interrupted write of EML + metadata can leave an inconsistent pair; audit fails closed, and a later full sync may repair a copy if Gmail still has it. Do not delete the archive or reset the database to fix this.

## Developer tests

Python 3.13 baseline:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

63 tests passed locally (including OAuth CSP regression checks for localhost and HTTPS): legacy regressions, local filesystem backup/restore, NFS detection with simulated mount, SFTP fake transport, S3 fake service and Botocore request validation, setup/login/reauthorization/settings using simulated Google responses, corruption and identity failures, LAN login and downloads after setup, rejected foreign Host/peer values, custom ports, and strict HTTPS origin handling. A separate local Uvicorn smoke test also reached the service through its non-loopback address. The DEV4 code commit passed Development CI including the Docker build and clean setup smoke test. DEV5 regression tests additionally cover account creation on an existing archive, duplicate/overlapping destinations, wrong-account OAuth, independent same-ID messages, scoped CSRF and job queues, reauthorization, live HTTP status and polling behavior in a Node.js DOM/fetch harness. A local automated Chromium test was blocked by the environment's browser policy; the maintainer completed Google consent/NFS setup and accepted the DEV5 validation and production promotion. DEV5 CI and post-merge CI passed. Real provider compatibility, individual full/incremental/audit/restore results, and independent recovery on each deployment are not certified by these tests.

## Releases and license

Use [GitHub Releases](https://github.com/fdm91github/gmail-backupper/releases) for versioned source downloads. The first stable release is `v1.0.0`. Version tags must not be moved or overwritten; use a new SemVer version for corrections. Prereleases use e.g. `v1.1.0-beta.1` and `v1.1.0-rc.1`. Prefer an exact version tag in production. Docker Hub distribution is planned; no prebuilt registry image is published yet. No license grant has been published yet; a license remains pending maintainer confirmation.

## Support and development

If you find Gmail Backupper useful, you can [sponsor the maintainer on GitHub](https://github.com/sponsors/fdm91github). Support is entirely optional. See [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md) and [issues](https://github.com/fdm91github/gmail-backupper/issues). Update this README and the changelog with functional changes. Close issues only when their acceptance criteria have been verified.
