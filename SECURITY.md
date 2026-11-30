# Security

This is development code, not a supported release. Use only a disposable test mailbox and dedicated archive storage. Managed setup refuses Gmail retention. Do not expose the HTTP backend publicly; use loopback/tunnel or a trusted HTTPS proxy. Protect the private state volume, including OAuth and backend credentials. Do not reuse the archive identity or attach a production archive to an experimental instance.

Report suspected vulnerabilities privately to the maintainer. Never attach real EML files, tokens, credentials, bootstrap codes, database dumps or infrastructure details to public issues. Use synthetic reproductions.
