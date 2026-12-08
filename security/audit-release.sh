#!/usr/bin/env bash
# Build and audit the exact reviewed development commit. No registry push, credentials, or production mounts.
set -euo pipefail
set +x
umask 077
revision=${1:?Exact develop commit required}
version=${2:?Release version required}
case "$version" in 1.1.2|1.2.0|1.3.0|1.3.1|1.3.2|1.3.3) ;; *) echo 'Unsupported release version' >&2; exit 1 ;; esac
mode=${3:-}
[[ $# -le 3 && ( -z "$mode" || "$mode" == --collect-only ) ]] || { echo 'Usage: audit-release.sh REVISION VERSION [--collect-only]' >&2; exit 1; }
[[ "$revision" =~ ^[a-f0-9]{40}$ && "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid revision or release version" >&2; exit 1; }
for cmd in docker git python3 tar df awk mktemp seq sed tee stat; do command -v "$cmd" >/dev/null || { echo "Missing command: $cmd" >&2; exit 1; }; done
docker info >/dev/null
docker buildx version >/dev/null
# In rootless Docker, namespace UID/GID 0 maps to the unprivileged daemon
# owner, not to host root. Use that identity only for the scanner's private
# bind mounts; never change the application UID or relax its security controls.
scanner_user="$(id -u):$(id -g)"
security_options=$(docker info --format '{{range .SecurityOptions}}{{println .}}{{end}}')
if grep -Fxq 'name=rootless' <<< "$security_options"; then
  socket=${DOCKER_HOST:-}; socket=${socket#unix://}
  if [[ "$(id -u)" == 0 || -n "${DOCKER_CONTEXT:-}" || "${DOCKER_HOST:-}" != unix:///* || ! -S "$socket" ]] ||
     [[ "$(stat -Lc '%u' "$socket")" != "$(id -u)" ]]; then
    echo 'Rootless audit requires the daemon owner and an explicit, owned local Unix DOCKER_HOST; unset DOCKER_CONTEXT.' >&2
    exit 1
  fi
  if ! docker info --format '{{json .}}' | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not (d.get("CgroupDriver")=="systemd" and str(d.get("CgroupVersion"))=="2" and d.get("MemoryLimit") is True and d.get("CpuCfsQuota", d.get("CPUCfsQuota")) is True))'; then
    echo 'Rootless audit requires working cgroup v2 CPU and memory limits; refusing to build.' >&2
    exit 1
  fi
  scanner_user=0:0
fi
root=${AUDIT_ROOT:-$HOME/gmail-backupper-security}
mkdir -p "$root"
root=$(cd "$root" && pwd -P)
report=$(mktemp -d "$root/audit-$version-XXXXXXXX")
scratch=$(mktemp -d "$root/.audit-XXXXXXXX")
app= worker= state= archive= test_image=
cleanup() {
  [[ -z "$worker" ]] || docker rm -f "$worker" >/dev/null 2>&1 || true
  [[ -z "$app" ]] || docker rm -f "$app" >/dev/null 2>&1 || true
  [[ -z "$archive" ]] || docker volume rm "$archive" >/dev/null 2>&1 || true
  [[ -z "$state" ]] || docker volume rm "$state" >/dev/null 2>&1 || true
  [[ -z "$test_image" ]] || docker image rm "$test_image" >/dev/null 2>&1 || true
  rm -rf -- "$scratch"
  printf "Private reports retained in: %s\n" "$report" >&2
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$scratch/source" "$scratch/cache" "$scratch/tmp"
# Leave headroom for build layers, scanner, image archive and temporary extraction.
for disk in "$root" "$(docker info --format '{{.DockerRootDir}}')"; do
  free=$(df -PB1 "$disk" | awk 'NR==2 {print $4}')
  [[ "$free" =~ ^[0-9]+$ ]] && ((free >= 8589934592)) || { echo "Need at least 8 GiB free on $disk; aborting." >&2; exit 1; }
done
printf 'Candidate: %s\nRevision: %s\nUTC: %s\n' "$version" "$revision" "$(date -u +%FT%TZ)" > "$report/inventory.txt"
git clone --depth 1 --branch develop https://github.com/fdm91github/gmail-backupper.git "$scratch/git"
[[ "$(git -C "$scratch/git" rev-parse HEAD)" == "$revision" ]] || { echo 'Develop changed; refusing to build a different revision.' >&2; exit 1; }
# Keep the enclosing audit directories private (umask 077), but preserve the
# tracked source's canonical archive modes for non-root image users. GNU tar
# otherwise applies the caller's umask when extracting as an ordinary user.
git -C "$scratch/git" -c tar.umask=0022 archive HEAD | \
  tar --extract --same-permissions --no-same-owner -f - -C "$scratch/source"
if [[ "$(stat -c '%a' "$scratch")" != 700 ||
      "$(stat -c '%a' "$report")" != 700 ||
      "$(stat -c '%a' "$scratch/source/gmail_archive")" != 755 ||
      "$(stat -c '%a' "$scratch/source/gmail_archive/__init__.py")" != 644 ]]; then
  echo 'Unexpected private directory or application source permissions; refusing to build.' >&2
  exit 1
fi
printf 'Private workspace and tracked application source modes: PASS\n'
# Normal gate mode still requires the tracked, reviewed approval before building.
# Collection mode gathers evidence for a new version and NEVER creates gate.json.
if [[ "$mode" != --collect-only ]]; then
python3 - "$scratch/source" "$version" <<'PY_SCOPE'
import sys,json,pathlib
root=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(root/'security'))
import release_gate as g
p=g.read_json(root/'security/approved-risk.json')
g.require(p['version']==sys.argv[2] and g.source_scope(root)==p['source_scope'], 'Source or version is outside approved scope')
g.require(g.instant(p['valid_from']) <= g.datetime.now(g.timezone.utc) < g.instant(p['expires_at']), 'Approval not effective or expired')
PY_SCOPE
else
  printf 'EVIDENCE COLLECTION ONLY - not a release-security pass or risk acceptance.\n' | tee -a "$report/inventory.txt"
fi
# Validate all supported Compose configurations without starting any stack.
(
  cd "$scratch/source"
  export GB_NFS_SERVER=127.0.0.1 GB_NFS_EXPORT=/test GB_ARCHIVE_PATH="$scratch/unused-bind" GB_PORT=18766 GB_BIND=127.0.0.1 GB_PUBLIC_URL= GB_DEFAULT_LANGUAGE=en GB_IMAGE="gmail-backupper:$version" COMPOSE_PROJECT_NAME=gb-audit-config
  unset COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROFILES
  docker compose -f compose.yaml config --format json > "$report/compose-base.json"
  docker compose -f compose.portainer.yaml config --format json > "$report/compose-image.json"
  docker compose -f compose.yaml -f compose.nfs.yaml config --format json > "$report/compose-nfs.json"
  docker compose -f compose.yaml -f compose.local.yaml config --format json > "$report/compose-local.json"
  docker compose -f compose.yaml -f compose.local.yaml -f compose.nfs.yaml config --format json > "$report/compose-combined.json"
  docker compose -f compose.portainer.yaml -f compose.local.yaml -f compose.nfs.yaml config --format json > "$report/compose-image-combined.json"
  if [[ -f compose.dockerhub.yaml ]]; then
    docker compose -f compose.dockerhub.yaml config --format json > "$report/compose-dockerhub-volume.json"
    docker compose -f compose.dockerhub.local.yaml config --format json > "$report/compose-dockerhub-local.json"
    docker compose -f compose.dockerhub.nfs.yaml config --format json > "$report/compose-dockerhub-nfs.json"
    docker compose -f compose.dockerhub.local-nfs.yaml config --format json > "$report/compose-dockerhub-combined.json"
  fi
)
python3 - "$scratch/source" "$report" <<'PY_COMPOSE'
import pathlib,sys
source,report=map(pathlib.Path,sys.argv[1:])
sys.path.insert(0,str(source/'security'))
import release_gate as gate
for path in sorted(report.glob('compose-*.json')):
    gate.compose_ok(gate.read_json(path))
print('All rendered Compose variants satisfy the baseline isolation checks.')
PY_COMPOSE

# Never build from the running Compose project or tag its local image name.
candidate="gmail-backupper-security:$version-${scratch##*-}"
if docker image inspect "$candidate" >/dev/null 2>&1; then echo 'Unexpected existing candidate tag.' >&2; exit 1; fi
docker buildx build --load --pull --no-cache --provenance=false --sbom=false --iidfile "$scratch/image-id" --tag "$candidate" \
    --label "org.opencontainers.image.source=https://github.com/fdm91github/gmail-backupper" \
    --label "org.opencontainers.image.revision=$revision" \
    --label "org.opencontainers.image.version=$version" \
    "$scratch/source" 2>&1 | tee "$report/build.log"
image=$(docker image inspect --format '{{.Id}}' "$candidate")
printf 'Local candidate tag: %s\n' "$candidate" | tee -a "$report/inventory.txt"
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]] || { echo 'Invalid candidate image ID.' >&2; exit 1; }
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}} {{.Config.User}}' "$image" | sed 's/^/Candidate image, platform, user: /' | tee -a "$report/inventory.txt"
[[ "$(docker image inspect --format '{{.Config.User}}' "$image")" == '10001:10001' ]] || { echo 'Unexpected runtime user.' >&2; exit 1; }
platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")
[[ "$platform" == linux/amd64 ]] || { echo 'This audit is prepared for linux/amd64 only.' >&2; exit 1; }
docker image inspect --format '{{json .RootFS.Layers}}' "$image" > "$scratch/layers.json"
docker image save -o "$scratch/image.tar" "$image"
config_digest=$(python3 "$scratch/source/security/image_identity.py" "$scratch/image.tar" "$revision" "$version" "$platform" "$scratch/layers.json" "$image" "$report/archive-identity.json")
printf 'Candidate config digest: %s\n' "$config_digest" | tee -a "$report/inventory.txt"
printf 'Engine image ID and saved config/layer identity verified.\n' | tee -a "$report/inventory.txt"
# Use dedicated, empty random-named volumes and no network or published ports.
name="gb-audit-${scratch##*-}"
state_name="$name-state"; archive_name="$name-archive"
for v in "$state_name" "$archive_name"; do
  if docker volume inspect "$v" >/dev/null 2>&1; then echo 'Unexpected existing test volume.' >&2; exit 1; fi
done
state=$(docker volume create --label "gmail-backupper.audit=$name" "$state_name")
archive=$(docker volume create --label "gmail-backupper.audit=$name" "$archive_name")
common=(--network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp:mode=1777,size=256m --mount "type=volume,source=$state,target=/data" --mount "type=volume,source=$archive,target=/storage/local" -e GB_PUBLIC_URL= -e GB_PORT=8766)
app=$(docker run -d --name "$name-app" "${common[@]}" "$image")
worker=$(docker run -d --name "$name-worker" "${common[@]}" "$image" python -m gmail_archive.runtime worker)
health_check='import urllib.request; r=urllib.request.Request("http://127.0.0.1:8766/healthz",headers={"Host":"localhost:8766"}); assert urllib.request.urlopen(r,timeout=3).read()==b"setup required"'
ready=0
for _ in $(seq 1 30); do
  if docker exec "$app" python -c "$health_check" >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
[[ "$ready" == 1 ]] || { echo 'Isolated setup healthcheck failed.' >&2; exit 1; }
for cid in "$app" "$worker"; do
  [[ "$(docker exec "$cid" python -c 'import gmail_archive; print(gmail_archive.__version__)')" == "$version" ]]
  docker exec "$cid" sh -c 'test "$(id -u)" = 10001 && test "$(id -g)" = 10001 && test -w /data && test -w /storage/local && test ! -f /data/config.json'
done
docker exec "$app" sh -c 'test -s /data/bootstrap-token && umask 077 && printf smoke > /storage/local/.publish-smoke'
docker exec "$worker" sh -c 'test "$(cat /storage/local/.publish-smoke)" = smoke && rm /storage/local/.publish-smoke && test ! -f /data/archive.sqlite3'
docker exec -i "$app" python - <<'PYTHON_RUNTIME' | tee "$report/runtime-packages.txt"
import importlib.metadata as md
import importlib.util
import sqlite3, ssl, urllib3, sys
for name in ('pip', 'ensurepip'):
    assert importlib.util.find_spec(name) is None, name + ' unexpectedly importable'
for name in ('pip', 'setuptools', 'msgpack', 'urllib3', 'fastapi', 'uvicorn'):
    try:
        d=md.distribution(name)
        print(name, d.version, str(d.locate_file('')))
    except md.PackageNotFoundError:
        print(name, 'not installed')
print('Python:', sys.version)
print('SQLite:', sqlite3.sqlite_version)
print('OpenSSL:', ssl.OPENSSL_VERSION)
print('urllib3:', urllib3.__version__, urllib3.__file__)
assert tuple(map(int,urllib3.__version__.split('.')[:2])) >= (2,8)
PYTHON_RUNTIME
for service in app worker; do
  if [[ "$service" == app ]]; then cid=$app; else cid=$worker; fi
  docker exec -i "$cid" python - < "$scratch/source/security/runtime_evidence.py" > "$report/$service-evidence.json"
done
docker exec "$app" dpkg-query -W -f='${Package} ${Version}\n' > "$report/debian-packages.txt"
if [[ "$version" == 1.3.0 || "$version" == 1.3.1 || "$version" == 1.3.2 || "$version" == 1.3.3 ]]; then
  docker run --rm --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
    --tmpfs /tmp:mode=1777,size=512m --entrypoint python "$image" \
    -c 'import importlib.util,pathlib,subprocess; assert importlib.util.find_spec("pypff") is None; assert not pathlib.Path("/opt/gb-pst").exists(); assert not pathlib.Path("/usr/share/dotnet").exists(); pkgs=subprocess.check_output(["dpkg-query","-W","-f=${Package}\\n"],text=True).splitlines(); assert not any(n.startswith(("libpff","libbfio","libicu","dotnet","aspnetcore","python3-pypff")) for n in pkgs); print("PST_DEPENDENCIES_ABSENT")' | tee "$report/backup-probe.log"
  docker run --rm --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
    --tmpfs /tmp:mode=1777,size=512m --entrypoint python "$image" -m gmail_archive.backup_probe | tee -a "$report/backup-probe.log"
  grep -Fxq 'DR_PROBE_OK accounts=2 messages=4 original_eml=verified protected=verified' "$report/backup-probe.log"
  grep -Fxq 'PST_DEPENDENCIES_ABSENT' "$report/backup-probe.log"
  printf 'Exact-image portable disaster recovery: PASS\n' | tee -a "$report/inventory.txt"
fi
printf 'Isolated app and worker smoke: PASS\n' | tee -a "$report/inventory.txt"
docker rm -f "$worker" "$app" >/dev/null; worker= app=
docker volume rm "$archive" "$state" >/dev/null; archive= state=
# Full regression in the test-only target, using the same locked runtime dependencies.
# Mount only the freshly archived tracked source, not a live stack or user home.
test_image="gmail-backupper-regression:$version-${scratch##*-}"
docker buildx build --load --target regression --provenance=false --sbom=false --tag "$test_image" "$scratch/source" 2>&1 | tee "$report/regression-build.log"
docker run --rm --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --tmpfs /tmp:mode=1777,size=512m --mount "type=bind,source=$scratch/source,target=/app,readonly" \
  -e PYTHONDONTWRITEBYTECODE=1 "$test_image" python -m pytest -q -p no:cacheprovider 2>&1 | tee "$report/pytest.log"
# JS test runs offline, in its own disposable Node container.
docker pull docker.io/library/node:22-alpine
docker run --rm --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --mount "type=bind,source=$scratch/source,target=/src,readonly" --workdir /src \
  --entrypoint sh docker.io/library/node:22-alpine -ec 'node tests/live.test.js && node tests/exclusions.test.js' 2>&1 | tee "$report/node.log"
printf 'Full Python and JavaScript regressions: PASS\n' | tee -a "$report/inventory.txt"
# Scan a saved archive of the precise candidate image, not the live containers.
scanner_ref="docker.io/aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
docker pull "$scanner_ref"
scanner=$(docker image inspect --format '{{.Id}}' "$scanner_ref")
docker image inspect --format '{{.Id}} {{json .RepoDigests}}' "$scanner" > "$report/scanner-image.txt"
trivy() {
  docker run --rm --cpus=1 --memory=2g --cap-drop=ALL --security-opt=no-new-privileges --user "$scanner_user" -e HOME=/cache \
    -v "$scratch/cache:/cache" -v "$scratch/tmp:/tmp" -v "$scratch:/input:ro" -v "$report:/report" \
    "$scanner" --cache-dir /cache "$@"
}
trivy image --input /input/image.tar --scanners vuln,misconfig,secret --image-config-scanners misconfig,secret --ignorefile /dev/null --exit-code 0 --format json --list-all-pkgs --output /report/image.json
trivy image --input /input/image.tar --format cyclonedx --output /report/sbom.cdx.json
trivy fs --scanners vuln,misconfig,secret --ignorefile /dev/null --exit-code 0 --format json --list-all-pkgs --output /report/source.json /input/source
trivy --version > "$report/trivy-version.txt"
# Retain unfiltered raw results, scanner metadata and independent image identities.
cp "$scratch/cache/db/metadata.json" "$report/db-metadata.json"
cp "$scratch/layers.json" "$report/layers.json"
python3 - "$scratch/source" "$report" "$revision" "$version" "$candidate" "$image" "$config_digest" "$(git -C "$scratch/git" rev-parse 'HEAD^{tree}')" <<'PY_IDENTITY'
import json,pathlib,sys
source,report=map(pathlib.Path,sys.argv[1:3])
revision,version,tag,image,digest,tree=sys.argv[3:]
sys.path.insert(0,str(source/'security'))
import release_gate as gate
identity={'revision':revision,'version':version,'candidate_tag':tag,'image_id':image,'config_digest':digest,'source_tree':tree,'diff_ids':gate.read_json(report/'layers.json'),'source_scope':gate.source_scope(source)}
(report/'identity.json').write_text(json.dumps(identity,indent=2,sort_keys=True)+'\n')
PY_IDENTITY
if [[ "$mode" == --collect-only ]]; then
  python3 "$scratch/source/security/candidate_summary.py" "$report" | tee "$report/summary.txt"
  test ! -e "$report/gate.json"
  printf 'COLLECTED_NOT_APPROVED: %s\nRetain exact image: %s (%s)\nNo release-security success, registry push, merge, or live changes performed.\n' "$report" "$candidate" "$image"
  exit 0
fi
python3 "$scratch/source/security/release_gate.py" --source "$scratch/source" --report "$report" \
  --revision "$revision" --config-digest "$config_digest" --layers "$report/layers.json" 2>&1 | tee "$report/summary.txt"
printf 'Candidate audit complete: %s\nNo registry push or production changes performed.\n' "$candidate"
