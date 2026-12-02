#!/usr/bin/env bash
# Development-only smoke test. Never mount or modify a live account.
set -euo pipefail
revision="${1:?Usage: security/pst-probe.sh FULL_REVIEWED_COMMIT}"
[[ "$revision" =~ ^[0-9a-f]{40}$ ]]
[[ "$(git rev-parse HEAD)" == "$revision" ]]
[[ "$(uname -m)" == x86_64 ]] || { echo 'PST probe requires linux/amd64'; exit 1; }
docker buildx version >/dev/null
root=$(docker info --format '{{.DockerRootDir}}')
free=$(df -Pk "$root" | awk 'NR==2 {print $4}')
[[ "$free" =~ ^[0-9]+$ && "$free" -ge 8388608 ]] || {
    echo 'At least 8 GiB free space in DockerRootDir is required.' >&2; exit 1;
}
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
git archive "$revision" | tar -xf - -C "$scratch"
sdk_tag=mcr.microsoft.com/dotnet/sdk:10.0
docker pull --platform linux/amd64 "$sdk_tag"
sdk=$(docker image inspect "$sdk_tag" --format '{{range .RepoDigests}}{{println .}}{{end}}' |
    grep -m1 '^mcr\.microsoft\.com/dotnet/sdk@sha256:[0-9a-f]\{64\}$')
[[ "$sdk" =~ ^mcr\.microsoft\.com/dotnet/sdk@sha256:[0-9a-f]{64}$ ]]
tag="gmail-backupper-pst-probe:${revision:0:12}"
printf 'Revision: %s\nSDK: %s\nProbe image: %s\n' "$revision" "$sdk" "$tag"
docker buildx build --load --platform linux/amd64 --pull --target pst-candidate \
    --build-arg "PST_SDK_IMAGE=$sdk" --label "org.opencontainers.image.revision=$revision" \
    --tag "$tag" "$scratch"
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=1024m,mode=1777 \
    --entrypoint python "$tag" -m gmail_archive.pst_probe
docker image inspect "$tag" --format 'Probe image ID: {{.Id}}'
echo 'Development probe only: no production changes, no release approval.'
