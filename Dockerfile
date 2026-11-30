FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 GMAIL_ARCHIVE_CONFIG=/data/config.json GB_LOCAL_ROOT=/storage/local GB_NFS_ROOT=/storage/nfs
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && \
    groupadd --gid 10001 backup && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin backup && \
    mkdir -p /data /storage/local /storage/nfs && chown -R 10001:10001 /data /storage/local && chmod 0700 /data /storage/local
COPY gmail_archive/ ./gmail_archive/
COPY templates/ ./templates/
COPY static/ ./static/
USER 10001:10001
EXPOSE 8766
CMD ["python", "-m", "gmail_archive.runtime"]
