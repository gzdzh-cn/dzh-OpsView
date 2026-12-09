#!/usr/bin/env bash
# Produce a standalone archive for the SaaS test node, without touching
# version tags or the ordinary installer/release output.
set -euo pipefail
umask 077
export COPYFILE_DISABLE=1
root=$(cd "$(dirname "$0")/.." && pwd)
version="${1:?use a private version, e.g. v0.1.6}"
platform="${2:-amd64}"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$platform" =~ ^(amd64|arm64)$ ]]
out="$root/dist/saas-private-$version-linux-$platform"
mkdir "$out"
mkdir "$out/bin"
for component in opsview executor plugin-worker pack saas-site; do
    binary="opsview-$component"
    [[ "$component" != opsview ]] || binary=opsview
    (cd "$root/server" && CGO_ENABLED=0 GOOS=linux GOARCH="$platform" go build -trimpath \
        -ldflags="-s -w -X opsview/internal/version.Current=${version#v}" -o "$out/bin/$binary" "./cmd/$component")
done
cp "$root/server/internal/saasintegration/openapi.json" "$out/openapi.json"
printf '%s\n' "$version" > "$out/VERSION"
tar -C "$out" -czf "$out/opsview-$version-linux-$platform.tar.gz" bin openapi.json VERSION
(cd "$out" && if command -v sha256sum >/dev/null; then sha256sum ./*.tar.gz; else shasum -a 256 ./*.tar.gz; fi) > "$out/SHA256SUMS"
printf '%s\n' "$out"
