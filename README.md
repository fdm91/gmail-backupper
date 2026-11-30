# Gmail Backupper

Self-hosted Gmail backup for personal use.

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor%20on%20GitHub-%E2%9D%A4-ea4aaa?style=flat-square&logo=github)](https://github.com/sponsors/fdm91github)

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

## Support the project

If you find Gmail Backupper useful and would like to support its development, you can [sponsor the maintainer on GitHub](https://github.com/sponsors/fdm91github). Your support helps fund ongoing development, testing, documentation and maintenance. Sponsorship is entirely optional; the project does not require payment to use its features.

## Development

See [issues](https://github.com/fdm91github/gmail-backupper/issues) for the initial release gates. Update this README and the changelog with every functional change. Close issues only when their acceptance criteria have been verified.
