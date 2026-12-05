# Use the same supported Debian/Python base for dependencies and runtime.
ARG PYTHON_IMAGE=python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
FROM ${PYTHON_IMAGE} AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# Install available stable/security updates at image build time, never on the host.
RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/*

FROM base AS dependencies
WORKDIR /build
COPY requirements.txt requirements-runtime.lock requirements-runtime-linux-amd64.lock ./
COPY security/check_runtime_lock.py ./security/
# Reject unsupported platforms and inconsistent locks before installation.
# The runtime venv has no pip, and only the reviewed wheels may be installed.
RUN python security/check_runtime_lock.py && \
    python -m venv --without-pip /opt/venv && \
    python -m pip --isolated --python /opt/venv install --no-cache-dir --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r requirements-runtime-linux-amd64.lock && \
    python -m pip --isolated --python /opt/venv install --dry-run --no-index -r requirements.txt && \
    python -m pip --python /opt/venv check && \
    /opt/venv/bin/python security/check_runtime_lock.py --installed

# Test-only target, excluded from the final runtime image.
FROM dependencies AS regression
COPY requirements-dev.txt ./
RUN python -m pip --python /opt/venv install --no-cache-dir -c requirements-runtime.lock -r requirements-dev.txt && \
    python -m pip --python /opt/venv check
ENV PATH="/opt/venv/bin:${PATH}"
WORKDIR /app

FROM base AS runtime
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
