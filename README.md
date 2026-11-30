# Gmail Backupper

Self-hosted Gmail backup for personal use.

**Status:** development of the first public release, `0.1.0`. No deployable release has been published yet.

The project is being adapted from an existing Gmail archive application. The intended first release provides a browser-based setup wizard, Gmail OAuth, verified EML backups, label filtering, message browsing, attachment downloads, batch removal of local copies and recovery of messages missing from Gmail. Archive destinations: local storage, NFS, SFTP and S3-compatible storage.

## Installation

The supported deployment instructions will be published here once a clean installation has passed the release checks. Do not deploy the development branch against a real mailbox.

## Releases

Use [GitHub Releases](https://github.com/fdm91github/gmail-backupper/releases) for versioned downloads. Stable versions will use immutable SemVer tags such as `v0.1.0`. Beta and release candidates use `v0.1.0-beta.1` and `v0.1.0-rc.1`.

Moving channel tags:
- `stable` and `latest`: newest approved stable release only.
- `beta`: newest approved beta.
- `release-candidate` (and optional `rc`): newest approved release candidate.

Prereleases must never advance stable/latest. A channel without a validated release remains unpublished. Every published version has a matching GitHub Release, release notes and verified test/build results. Docker image tags will follow the same policy when container publishing is enabled.

## Safety

Retention is opt-in and off by default. Remote permanent deletion is out of scope. Never publish credentials, tokens, mailbox contents, real runtime configuration or personal infrastructure details in issues, logs or source code.

## Development

See [issues](https://github.com/fdm91github/gmail-backupper/issues) for the initial release gates. Update this README and the changelog with every functional change. Close issues only when their acceptance criteria have been verified.
