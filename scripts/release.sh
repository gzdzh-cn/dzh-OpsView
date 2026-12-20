#!/usr/bin/env bash
set -euo pipefail
export COPYFILE_DISABLE=1
cd "$(dirname "$0")/.."
output=${OPSVIEW_RELEASE_DIR:-"$PWD/dist"}
mkdir -p "$output"
output=$(cd "$output" && pwd)
stage=$(mktemp -d "$output/.release.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
for arch in amd64 arm64; do
  name="opsview-linux-$arch"
  release_dir="$stage/$name"
  mkdir -p "$release_dir/bin" "$release_dir/deploy" "$release_dir/packages"
  for component in opsview executor plugin-worker pack saas-site; do
    binary="opsview-$component"
    [ "$component" != opsview ] || binary=opsview
    (cd server && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags='-s -w' -o "$release_dir/bin/$binary" "./cmd/$component")
  done
  cp deploy/*.service deploy/*.sh "$release_dir/deploy/"
  cp -R packages/catalog packages/plugins "$release_dir/packages/"
  cp README.md 安装教程.md 软件管理实现说明.md 项目介绍.md "$release_dir/"
  cp -R docs "$release_dir/"
  mkdir -p "$release_dir/contracts"
  cp server/internal/saasintegration/openapi.json "$release_dir/contracts/saas-openapi.json"
  cp packages/README.md "$release_dir/packages/README.md"
  cp -R packages/examples "$release_dir/packages/"
  cp install.sh "$release_dir/bin/opsview-install.sh"
  tar --no-xattrs -C "$stage" -czf "$stage/$name.tar.gz" "$name"
done
cp install.sh "$stage/install.sh"
(
  cd "$stage"
  if command -v sha256sum >/dev/null; then
    sha256sum opsview-linux-{amd64,arm64}.tar.gz install.sh > SHA256SUMS
  else
    shasum -a 256 opsview-linux-{amd64,arm64}.tar.gz install.sh > SHA256SUMS
  fi
)
mv "$stage"/*.tar.gz "$stage/install.sh" "$stage/SHA256SUMS" "$output/"
for arch in amd64 arm64; do
  name="opsview-linux-$arch"
  rm -rf "$output/$name"
  mv "$stage/$name" "$output/$name"
done
