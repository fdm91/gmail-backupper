# PST dependency review (development)

The synthetic single-part and multi-part tests of c787ed5f7d3f3c860b0e6d8f8209f7340f2e33c5 passed independent libpff readback. The latter verified 80 messages and all 80 native attachments in two Unicode PST files. Classic Outlook acceptance of the small synthetic file has since been confirmed by the maintainer. The tested writer and lock are retained. This is not a security or distribution approval.

## Locked inputs

- SDK 10.0.404, runtime 10.0.15, linux-x64.
- SDK image: `mcr.microsoft.com/dotnet/sdk@sha256:046c6df62a10abcd536338aeefa0aba0faa63d028f35250e50ef62feb2a034db`.
- `gmail_archive/pst_writer/packages.lock.json` is the lock captured from the tested build, SHA-256 `b642785a1dabc5c63fecc800eead875ee3516b13a485d825218786c516c3bcd3`.
- All five resolved package versions and SHA-512 content hashes matched the published application's deps.json. Locked-mode restore remains mandatory. All NuGet audit warnings/errors remain fatal.
- The runtimeconfig and deps.json both identify Microsoft.NETCore.App 10.0.15. The runtime pack has no content hash in this package lock; inventory and verify its original package, apphost, actual published DLL/native bytes, and redistributed notices separately. A version match is not complete binary provenance.

| Dependency | Version | Upstream license information |
|---|---|---|
| PstBuilder | 1.3.0 | [MIT](https://www.nuget.org/packages/PstBuilder/1.3.0) |
| PstBuilder.Eml | 1.3.0 | [MIT](https://www.nuget.org/packages/PstBuilder.Eml/1.3.0) |
| MimeKit | 4.17.0 | [MIT](https://www.nuget.org/packages/MimeKit/4.17.0) |
| BouncyCastle.Cryptography | 2.6.2 | [MIT-derived license; bundled modified Bzip2 under Apache-2.0](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.6.2) |
| System.Security.Cryptography.Pkcs | 10.0.15 | [MIT](https://www.nuget.org/packages/System.Security.Cryptography.Pkcs/10.0.15) |
| Microsoft.NETCore.App.Runtime.linux-x64 | 10.0.15 | [MIT and third-party notices](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.linux-x64/10.0.15) |
| libpff / python3-pypff | Debian 20180714-3.1 source | [Debian source and copyright](https://packages.debian.org/source/trixie/libpff) |

The listed license metadata is preliminary, not a substitute for the actual package copyright/license/notice files. Before publishing, verify official package bytes and their exact source revisions, collect the runtime and Bouncy Castle third-party notices and Apache obligations, and include corresponding source and notices for all added native Debian packages and their static dependencies. Preserve the existing release distribution requirements for the complete final image. Do not copy previous exception approvals forward. No source reconstruction or universal legal/security certification is claimed.

The 1.3.0 candidate includes the validated PST stage by default. The release audit inventories and hashes the actual published files and reader independently in both service containers, runs the small synthetic readback on the final image and requires Trivy package coverage for the five locked libraries plus the bundled runtime. The exact policy binds these inventories. Official original package/host/runtime bytes and complete notices/source review are still required before approval; this evidence is not a substitute for them. Do not publish the development probe image as a release.

## Reader refresh (candidate, #29)

The former Debian libpff/pypff 20180714 reader is retained only in historical evidence. A synthetic compatibility probe on the exact previous PST candidate with CPython 3.13.18 passed independent readback of three Unicode items, exact original MIME hashes, metadata and folders using upstream libpff-python 20261030. The wheel digest is `697d12582c4c963a9e2c8c7789ef59a8a5ff8dd4ef7ddbd3fa5717512d9ec51a`; the native extension digest is `a959a806f11dfb1a8755683d00cbdc84f0f21d5abdd0ba225c5e8ddbf943c1f2`. The new development image installs only this hash-locked binary wheel in the existing application venv, removes the redundant Debian interpreter and reader installation, and retains libicu76 for .NET. The independent subprocess still runs with Python isolated mode, sanitized environment and all prior readback checks. No change to the .NET writer or NuGet lock.

SUSE lists 20261030 packages as fixed for CVE-2026-110598 (https://www.suse.com/security/cve/CVE-2026-110598.html). This vendor result does not independently establish the wheel's source contents or the status of every bundled native component. Before release, verify PyPI Trusted Publisher attestations against the expected upstream repository, exact official wheel bytes and installed distribution files, corresponding source and bundled native library versions/licenses; review current advisories including statically linked components. Retain all original notices and corresponding source. Do not equate absence of a Debian scanner record with remediation. The new image must repeat the complete audit and exact reader inventory. The old 80-message split and Outlook tests remain historical writer evidence; repeat multi-part readback with the new reader. No release approval.
