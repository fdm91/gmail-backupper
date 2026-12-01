# Gmail Backupper 1.1.2 candidate (not released)

- Apply available security updates within Debian Trixie at build time.
- Install dependencies in a dedicated pip-free virtual environment using a separate build stage.
- Remove pip and the ensurepip bootstrap bundle from the final filesystem; require urllib3 >= 2.8.0.
- Preserve the existing application logic, user, storage mounts and persistent state.

The candidate is not yet a release. Exact image scan, tests and review of residual OS and Python findings are mandatory before promotion or registry publication. Do not deploy to production based on these notes. No existing Git tags are changed.
