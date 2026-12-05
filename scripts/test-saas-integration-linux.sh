#!/usr/bin/env bash
# Starts only disposable Nginx and TLS fixtures, with no external network.
set -euo pipefail
cd "$(dirname "$0")/../server"
saas_fixture_dir="$(mktemp -d /tmp/opsview-saas-test.XXXXXX)"
trap 'rm -rf -- "$saas_fixture_dir"' EXIT
saas_fixture_image="${OPSVIEW_SAAS_TEST_IMAGE:-nginx:1.28.0-bookworm}"
saas_fixture_arch="$(docker image inspect --format '{{.Architecture}}' "$saas_fixture_image")"
case "$saas_fixture_arch" in
  amd64|arm64) ;;
  *) printf 'Unsupported test image architecture: %s\n' "$saas_fixture_arch" >&2; exit 1 ;;
esac
CGO_ENABLED=0 GOOS=linux GOARCH="$saas_fixture_arch" go test -c -o "$saas_fixture_dir/executor.test" ./internal/executor
CGO_ENABLED=0 GOOS=linux GOARCH="$saas_fixture_arch" go build -o "$saas_fixture_dir/saas-site" ./cmd/saas-site
CGO_ENABLED=0 GOOS=linux GOARCH="$saas_fixture_arch" go test -c -o "$saas_fixture_dir/saasintegration.test" ./internal/saasintegration
docker run --rm --network none --mount "type=bind,source=$saas_fixture_dir,target=/fixture,readonly" \
  --tmpfs /test-release-inbox:size=160m,mode=0700,nodev,nosuid,noexec --env OPSVIEW_SAAS_DISK_FIXTURE=1 \
  --entrypoint /fixture/saasintegration.test "$saas_fixture_image" \
  -test.v -test.run '^TestReleaseInboxDiskPressure$'
docker run --rm --network none --mount "type=bind,source=$saas_fixture_dir,target=/fixture,readonly" \
  --env OPSVIEW_SAAS_NGINX_TEST_BINARY=/usr/sbin/nginx --env OPSVIEW_SAAS_SITE_TEST_BINARY=/fixture/saas-site --env OPSVIEW_SAAS_CDN_FIXTURE=isolated-container \
  --entrypoint /fixture/executor.test "$saas_fixture_image" \
  -test.v -test.run '^TestSaaS(Preflight|Provision|Activation|ManagedCertificateSwitch|ManagedSiteHealth|StandaloneRuntime|AliasRuntime)NativeNginx$'
