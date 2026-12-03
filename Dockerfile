# Use the same supported Debian/Python base for dependencies and runtime.
ARG PYTHON_IMAGE=python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
# Reviewed SDK 10.0.404 / .NET 10.0.15. Keep the immutable build input
# aligned with the committed NuGet lock and verify fresh security advisories.
ARG PST_SDK_IMAGE=mcr.microsoft.com/dotnet/sdk@sha256:046c6df62a10abcd536338aeefa0aba0faa63d028f35250e50ef62feb2a034db
FROM ${PST_SDK_IMAGE} AS pst-build
WORKDIR /src
COPY gmail_archive/pst_writer/ ./
RUN dotnet restore GbPstWriter.csproj --runtime linux-x64 --locked-mode && \
    dotnet publish GbPstWriter.csproj -c Release --runtime linux-x64 --self-contained true --no-restore -o /out && \
    cp packages.lock.json /out/packages.lock.json && dotnet --info > /out/sdk-build-info.txt

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# Install available stable/security updates at image build time, never on the host.
RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/*

FROM base AS dependencies
WORKDIR /build
COPY requirements.txt requirements-runtime.lock ./
COPY security/pst-reader/requirements.txt ./pst-reader-requirements.txt
# The target venv has no pip; use the builder's installer to populate it.
RUN python -m venv --without-pip /opt/venv && \
    python -m pip --python /opt/venv install --no-cache-dir -c requirements-runtime.lock -r requirements.txt && \
    python -m pip --isolated --python /opt/venv install --no-cache-dir --index-url https://pypi.org/simple --require-hashes --only-binary=:all: --no-deps -r pst-reader-requirements.txt && \
    python -m pip --python /opt/venv check && \
    /opt/venv/bin/python -I -c "import hashlib, importlib.metadata as md, pathlib, pypff; assert md.version('libpff-python') == '20261030'; assert str(pypff.get_version()) == '20261030'; assert hashlib.sha256(pathlib.Path(pypff.__file__).read_bytes()).hexdigest() == 'a959a806f11dfb1a8755683d00cbdc84f0f21d5abdd0ba225c5e8ddbf943c1f2'"

# Test-only target, excluded from the final runtime image.
FROM dependencies AS regression
COPY requirements-dev.txt ./
RUN python -m pip --python /opt/venv install --no-cache-dir -c requirements-runtime.lock -r requirements-dev.txt && \
    python -m pip --python /opt/venv check
ENV PATH="/opt/venv/bin:${PATH}"
WORKDIR /app

FROM base AS app-runtime
ENV GMAIL_ARCHIVE_CONFIG=/data/config.json GB_LOCAL_ROOT=/storage/local GB_NFS_ROOT=/storage/nfs
# The official Python base includes pip and an ensurepip bootstrap wheel.
# Remove them from the final filesystem; no application installer at runtime.
RUN python -m pip uninstall -y pip && \
    rm -rf /usr/local/lib/python3.13/ensurepip && \
    python -c "import importlib.util; assert importlib.util.find_spec('pip') is None; assert importlib.util.find_spec('ensurepip') is None"
COPY --from=dependencies /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"
WORKDIR /app
RUN groupadd --gid 10001 gmailbackupper && \
    useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin gmailbackupper && \
    mkdir -p /data /storage/local /storage/nfs && chown -R 10001:10001 /data /storage/local && chmod 0700 /data /storage/local
COPY gmail_archive/ ./gmail_archive/
COPY templates/ ./templates/
COPY static/ ./static/
USER 10001:10001
RUN test "$(id -un)" = gmailbackupper && test "$(id -u)" = 10001 && test "$(id -g)" = 10001 && test -w /data && test -w /storage/local && \
    python -c "import importlib.util, fastapi, uvicorn, multipart, jinja2, google.auth, google_auth_oauthlib, requests, itsdangerous, paramiko, boto3, qrcode, urllib3, sqlite3, ssl; assert importlib.util.find_spec('pip') is None; assert importlib.util.find_spec('ensurepip') is None; print('Runtime imports OK:', urllib3.__version__, sqlite3.sqlite_version, ssl.OPENSSL_VERSION)"
EXPOSE 8766
CMD ["python", "-m", "gmail_archive.runtime"]

# PST integration stage. Real writer and independent reader.
# The build fails if the synthetic account export cannot be independently read.
FROM app-runtime AS pst-probe-base
USER root
RUN apt-get update && apt-get install -y --no-install-recommends libicu76 && rm -rf /var/lib/apt/lists/*
COPY --from=pst-build /out /opt/gb-pst
COPY security/pst-reader/requirements.txt /opt/gb-pst/reader-requirements.txt
USER 10001:10001

# Unvalidated base exists only to diagnose synthetic readback failures without
# rebuilding the writer. It must never be published or used for real exports.
FROM pst-probe-base AS pst-candidate
RUN --network=none python -m gmail_archive.pst_probe
USER root
RUN touch /opt/gb-pst/validated && chmod 0444 /opt/gb-pst/validated
USER 10001:10001

# The final release target includes the exact locked and independently
# tested PST engine. Publication still requires the separate release gate.
FROM pst-candidate AS runtime
