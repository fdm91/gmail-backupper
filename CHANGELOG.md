# Changelog

## 1.3.3 — development candidate, not released

- Compact scrollable exclusion-rule list with distinct enabled/disabled states, responsive action hierarchy, aligned checkboxes, shared edit dialog and explicit removal confirmation (#46).
- Preview without saving preserves the entire draft, reports match/no-match/error in a native dialog, and has a server-rendered fallback. Account-scoped CSRF and stale-revision protections remain.
- Complete field/operator dropdown localization in EN/IT/ES/FR, explicit storage and scheduling option keys and rendered multilingual regressions.
- Raise the exclusion limit from 32 to 128 per account, including indexes 100–127; keep existing regex timeout, aggregate input and body limits. Verify backup/restore of all 128 rules; no in-place downgrade.
- Preserve schema-1 snapshot compatibility with 1.3.0/1.3.1/1.3.2; fresh exact-image Trivy and distribution approval required.

## 1.3.2 — published release

- Recover from persistent uncatalogued Gmail history references only after conservative remote reconciliation and confirmation that no archive object exists. Preserve a durable acquisition warning; keep automatic Gmail cleanup blocked while gaps remain (#43).
- Manual stable compatible Docker Hub version check below Security, with bounded cached public HTTPS lookup; no automatic upgrade (#41).
- Account-specific sender, subject and body exclusion rules with literal, wildcard and timeout-isolated regex matching, sample preview, full reassessment after changes, and unchanged existing archives (#42).
- Mandatory LanguagePolicy.md, explicit four-language catalog entries, localization of historical run diagnostics and additional language regressions.
- Retains schema-1 compatibility with 1.3.0/1.3.1. See the published v1.3.2 release and its artifact-specific security/distribution decisions.

## 1.3.1 — published release (historical development notes)

- Explicitly accept compatible schema-1 snapshots from 1.3.0 and 1.3.1; reject unknown versions and schemas (#31). Real old-image fixture acceptance remains required.
- Apply mandatory exact-image DR evidence and schema-2 review to 1.3.1; reject historical schema-1 policies for new releases (#38).
- Refuse a secondary managed configuration as an independent worker/CLI lock namespace and stop updating label preferences from read-only GET views (#32, partial).
- Restrict account onboarding inheritance to explicit shared defaults; validate config before claiming storage (#34, partial).
- Remove obsolete PST links and notification label, use runtime version for stylesheet cache and correct history wording (#39, partial).
- Require repeated Gmail metadata reads plus removal history or bounded full inventory before restore; preserve uncertain INSERT state and offer positive-only reconciliation (#33, pending validation).
- Validate a backup destination by unique write/readback and durably retain trusted completion receipts for read-only restart reconciliation (#35, pending validation).
- Record durable managed archive intents for EML saves, relabels and explicit deletion; reconcile verified outcomes without replaying ambiguous deletion (#32, pending validation).
- Remaining review findings and full isolated validation are pending; no previous security or distribution approval carries forward.


> **1.3.0 scope change (#30):** Withdraw the unreleased PST implementation and all associated runtime/build dependencies. Replace it with portable full-instance EML + SQLite backup and recovery. Earlier PST entries below are historical development notes, not shipped features. This note records the historical development scope; the published v1.3.0 release excludes PST.

## 1.3.0 — published release (historical development notes follow)

- Refresh the independent PST reader to the hash-locked upstream libpff-python 20261030 wheel, using the existing application interpreter. Synthetic compatibility passed; the new exact-image audit, native provenance and source/notice review remain mandatory. Reject missing reader scanner coverage and obsolete Debian reader/runtime packages. (#29)

- Retain the successful synthetic Unicode PST and large multi-part export checks (80 messages, two parts, 80 native attachment digests). Commit the observed NuGet dependency lock and pin the SDK image digest; require locked-mode restore with audit enabled. Classic Outlook acceptance confirmed; runtime-pack integrity, complete notices/source review and the final exact-image release gate remain mandatory. (#19)

- Populate the Unicode PST Name-to-ID map with a stable application-owned `GmailMessageId` named property on every exported message. The independent libpff reader rejected the previous mail-only export at open with `missing name to id map entries data`; the new property is meaningful archive metadata and populates the GUID, entry and string streams without dummy messages. Retain the mandatory count/folder/original-MIME and metadata hash readback and Outlook acceptance. Reject missing nested MIME messages rather than dereferencing null. (#19)

- Retain the successful PKCS 10.0.15 dependency fix. Add synthetic-only PST readback diagnostics and private sample evidence when the independent reader fails. Keep the unvalidated probe image separate, never mark it validated or publish it, and require the complete independent readback before building the validated development target. Normal worker diagnostics remain sanitized. (#19)

- Fix PST probe NuGet restore: pin System.Security.Cryptography.Pkcs and the self-contained .NET 10 runtime to 10.0.15. CVE-2026-70162 / CVE-2026-84008 are fixed starting with 10.0.13. Keep all dependency audit severities fatal, explicitly include transitives and fail on audit-data retrieval failures. Real PST build/readback and exact release audit remain required. (#19)

- Genuine Unicode PST export: queued, account-scoped export of all locally archived EMLs including protected and remote-absent mail, with independent original MIME and metadata readback; disabled when validated writer is absent. Large archives split into parts; synthetic single- and multi-part readback and classic Outlook acceptance passed. Final exact-image audit and source/notice review remain required. (#19)

- Optional account-specific Gmail Trash cleanup by age in days, disabled by default, with live RAW SHA-256 verification, bounded batches, permanent durable local protection before remote mutation, and deletion guards in all supported app paths. Old image rollback is unsafe after protection has been created (#27).
- Dismiss individual account-local notifications or all current notifications without deleting operational history. Persist dismissals, protect mutations with account-scoped CSRF and preserve new failures (#26).
- Retry transient Gmail `messages.get` HTTP 404s after processing other messages, with two bounded delayed attempts. Distinguish metadata and RAW retrieval and log recovery without counting a sync error. A persistent 404 alone no longer marks a message absent; reconcile explicit history deletion evidence and require a verified expected archive before acknowledging absence. Preserve the original history boundary, all existing EML data, and fail-closed retention for unverified or ambiguous cases (#24).

## 1.2.0 — release candidate; publication requires verified security gate

- Docker Hub-first installation guide and four complete image-only Compose variants.
- Per-account daily, hourly, weekly, monthly and minute-polling schedules with persisted slot deduplication.
- Explicit label exclusion review, optional queued local deletion of the reviewed copies and persistent tombstones; no Gmail mutations.
- Account-local recent failed operations in a top-right notification panel.
- Explicit per-account Google consent renewal or full OAuth Web client replacement, with offline identity validation and atomic selection of a verified private credential generation; no archive reset or restart.
- Refresh the cryptography wheel to 51.0.0 (upstream OpenSSL 4.1.1) and Paramiko to 5.0.1 to remove the known SHA-1 RSA vulnerability. Legacy SHA-1-only SSH servers are no longer supported. Verify the actual runtime and repeat the candidate audit.
- Added regression tests; full integration and release security gate pending. Native PST export and genuine Gmail push are not yet implemented.


## 1.1.2 — prepared; release pending verified image gate

- Separate Python dependency installation from runtime; remove pip and ensurepip from the final filesystem, constrain urllib3 and apply available Debian stable updates. Reviewed runtime dependency versions and pinned base; add a fail-closed raw-report security gate, approved time-limited exceptions and a dedicated host audit. Final image gate and publication remain pending (#16, #10).

## 1.1.1 — 2026-12-01

- Fix the vertical language picker using a compact upper-right dropdown with the current language visible, keyboard activation and no content shift.
- Scope sidebar styles; keep a single viewport-anchored dark background and compact login/MFA layout. Version the stylesheet URL to avoid stale cached styles.
- Update both README guides and local Compose image version. No changes to backup logic, authentication, MFA enrollment, storage or persistent state.
- 76 local regression tests, Node live refresh harness and offline Chromium layout checks at desktop/mobile sizes passed.

## 1.1.0 — 2026-12-01

- Optional host-directory archive mount: `GB_ARCHIVE_PATH` and `compose.local.yaml`, shared by web and worker. Missing host directories are rejected; the existing named volume remains the default. The state volume is unchanged.
- English, Spanish, French and Italian, including onboarding, account management, progress, authentication and administrator security. Original message contents, Gmail labels and provider diagnostic details are retained unchanged.
- Optional administrator MFA (RFC 6238 TOTP), QR code generated locally, single-use hashed recovery codes, replay protection, durable factor rate limiting, expiring login challenges, revocable sessions and an explicit local recovery command. Enrollment is available after onboarding, on the configured HTTPS or loopback origin. Existing administrators sign in again after upgrade; MFA is never enabled automatically.
- Complete equivalent English and Italian installation guides in README; network, backend, Compose and OAuth preparation before deployment.

## Upgrade

Wait for running/queued jobs, pause schedules and back up the private state and all archives. Keep the same Compose project, state and archive mounts unless performing a separate verified migration. Rebuild both services from `v1.1.0`, sign in again, verify the selected accounts and archive integrity, then restore schedules. Do not mount an empty host directory over an existing populated archive. See README for the full procedure and MFA-aware rollback precautions.

Automated tests cover TOTP interoperability vectors, challenge expiry, replay, recovery, authorization isolation, localization and existing backup workflows; a real browser/authenticator and provider-specific tests remain recommended. Source release; no Docker Hub publication is implied. Legacy import remains separate; managed automatic Gmail deletion is still disabled.


## 1.0.0 — 2026-12-01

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

Development entries below are historical.

## Unreleased — 0.1.0 development

- Imported the existing application core, web interface, worker and regression tests as a development snapshot.
- Generalized example configuration and UI branding; retention remains disabled by default.
- Handle message GET 404 during sync when a non-draft, expected local EML and metadata pass verification; advance the history cursor and keep the archive. Missing or corrupt expected copies and ambiguous errors remain fatal.
- Added regression coverage for repeated history events and fail-closed cases.

The first-run wizard, storage adapters, production safety review and clean Docker deployment are not complete. No stable release or license has been published yet.

## Unreleased - 0.1.0.dev1

- Added a protected first-run web wizard: random bootstrap code, administrator credentials, Google OAuth authorization code with state and PKCE, account validation, label selection, storage probe and optional daily schedule. Added authenticated settings and Google reauthorization.
- Added portable Local, mounted NFS, SFTP and S3-compatible storage, with per-instance identity marker, verified EML/metadata readback, trusted SSH host key, TLS and no local fallback. Label views are logical, not hardlinks.
- Added Dockerfile, Compose, Portainer image-only Compose and optional NFSv4 overlay. The worker waits for successful setup. Added development CI build/smoke workflow.
- Refused destination changes after the first run; same-target credential rotation is verified before saving. Reload settings in worker jobs and GUI requests.
- Kept existing copies when a label is disabled and prevented Gmail retention in managed development instances pending safety validation. Explicit local deletion remains available. Made restore fail closed on ambiguous INSERT and stopped automatic INSERT retries. Fixed void HTML tags swallowing subsequent preview content.
- Expanded local regression coverage to 55 tests (real local filesystem, simulated NFS/SFTP/S3/Google, SDK stubs). Live integration, Docker/Portainer validation and the first tagged release remain outstanding.

## Unreleased - 0.1.0.dev2

- Fix Docker image build failure (exit code 9) caused by Debian's existing `backup` system account/group. Create `gmailbackupper` instead, preserving UID/GID 10001:10001 and existing volume permissions.
- Separate dependency installation from account creation and validate non-root identity and write access at image build time. CI now builds images explicitly before the clean-stack smoke test.
- Reproduced the collision and verified the corrected account creation and directory permissions against isolated Debian 13 account files. Full Docker/Portainer rebuild remains pending; no release or channel tag has been published.

## Unreleased - 0.1.0.dev3

- Publish the GUI on all IPv4 interfaces by default in both Compose variants. Automatic LAN mode accepts localhost and literal private-network addresses on the configured port, checks the direct peer and rejects arbitrary Host values. Explicit GB_PUBLIC_URL retains strict origin validation.
- Keep Google OAuth on its canonical localhost or HTTPS origin; display first-run guidance on the LAN page and block incorrect-origin setup/renewal requests. Ordinary authenticated LAN use is supported after setup.
- Update security warnings, deployment instructions, health checks and CI smoke assertions. 58 local tests passed; a real Uvicorn non-loopback HTTP smoke test succeeded. Docker/Portainer redeploy and Google live authorization remain pending. No new release or channel tag.

## Unreleased - 0.1.0.dev4

- Fix OAuth form redirects blocked by Chromium CSP: allow only the Google authorization origin on setup and OAuth settings routes; keep other dashboard form policies and email preview restrictions unchanged.
- Extend setup and reauthorization regression tests to cover explicit HTTPS origins, redirect targets, CSP headers and preview restrictions. All 59 local tests passed; live browser/Google and deployment verification are pending.

## Unreleased - 0.1.0.dev5

- Add independent managed Gmail accounts under a single administrator, with account-scoped URLs and CSRF, separate catalog, OAuth, archive identity, storage, queue and schedule. Preserve the existing primary account in place.
- Process per-account queues sequentially; do not automatically delete or migrate account archives.
- Refresh overview, history and operation detail every four seconds while visible without navigating the page or querying Gmail. Avoid rewriting session cookies during polls.
- Simplify Italian interface labels, remove slogans, and add a custom multicolor G/upload SVG icon for the favicon and sidebar.
- 63 local regression tests passed including the Node.js polling harness. DEV5 CI, real browser and provider tests remain gates.
