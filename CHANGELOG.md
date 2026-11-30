# Changelog

## Unreleased — 0.1.0 development

- Imported the existing application core, web interface, worker and regression tests as a development snapshot.
- Generalized example configuration and UI branding; retention remains disabled by default.
- Handle message GET 404 during sync when a non-draft, expected local EML and metadata pass verification; advance the history cursor and keep the archive. Missing or corrupt expected copies and ambiguous errors remain fatal.
- Added regression coverage for repeated history events and fail-closed cases.

The first-run wizard, storage adapters, production safety review and clean Docker deployment are not complete. No stable release or license has been published yet.
