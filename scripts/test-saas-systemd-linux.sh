#!/usr/bin/env bash
# Runs the packaged site runtime under real systemd in a one-use container.
# No host root, network, service configuration, or writable host mount.
set -euo pipefail
cd "$(dirname "$0")/../server"
saas_systemd_fixture="$(mktemp -d /tmp/opsview-saas-systemd.XXXXXX)"
saas_systemd_container="$(basename "$saas_systemd_fixture")"
saas_acme_container=""
saas_systemd_mysql=""
saas_handoff_mysql_target=""
trap 'if [ -n "$saas_acme_container" ]; then docker rm "$saas_acme_container" >/dev/null 2>&1 || true; fi; if [ -n "$saas_handoff_mysql_target" ]; then docker rm -fv "$saas_handoff_mysql_target" >/dev/null 2>&1 || true; fi; if [ -n "$saas_systemd_mysql" ]; then docker rm -fv "$saas_systemd_mysql" >/dev/null 2>&1 || true; fi; docker rm -f "$saas_systemd_container" >/dev/null 2>&1 || true; rm -rf -- "$saas_systemd_fixture"' EXIT
saas_systemd_image="${OPSVIEW_SAAS_SYSTEMD_IMAGE:-opsview-site-runtime:acceptance}"
saas_systemd_test='^TestSaaSManagedRuntimeSystemd$'
saas_managed_cdn_fixture="${OPSVIEW_SAAS_MANAGED_CDN_FIXTURE:-0}"
if [ "$saas_managed_cdn_fixture" = 1 ]; then
  [ "${OPSVIEW_SAAS_SYSTEMD_FULL:-0}" = 1 ]
  [ -z "${OPSVIEW_SAAS_TEST_CLIENT_REPO:-}" ]
fi
if [ "${OPSVIEW_SAAS_SYSTEMD_FULL:-0}" = 1 ]; then
  saas_systemd_image="${OPSVIEW_SAAS_SYSTEMD_IMAGE:-opsview-managed-runtime:acceptance}"
  saas_systemd_test='^TestSaaSManaged(Workflow|Runtime)Systemd$'
fi
if [ "${OPSVIEW_SAAS_TARGET_HANDOFF_ONLY:-0}" = 1 ]; then
  [ "${OPSVIEW_SAAS_SYSTEMD_FULL:-0}" = 1 ]
  [ -z "${OPSVIEW_SAAS_TEST_CLIENT_REPO:-}" ]
  saas_systemd_test='^TestSaaSTargetHandoffSystemd$'
fi
if [ "${OPSVIEW_SAAS_MYSQL_HANDOFF_ONLY:-0}" = 1 ]; then
  [ "${OPSVIEW_SAAS_SYSTEMD_FULL:-0}" = 1 ]
  [ "${OPSVIEW_SAAS_SYSTEMD_MYSQL:-0}" = 1 ]
  [ -z "${OPSVIEW_SAAS_TEST_CLIENT_REPO:-}" ]
  saas_systemd_test='^TestSaaSMySQLHandoffCaptureSystemd$'
fi
saas_systemd_arch="$(docker image inspect --format '{{.Architecture}}' "$saas_systemd_image")"
case "$saas_systemd_arch" in amd64|arm64) ;; *) exit 1 ;; esac
if [ "${OPSVIEW_SAAS_SYSTEMD_ACME:-0}" = 1 ]; then
  [ "${OPSVIEW_SAAS_SYSTEMD_FULL:-0}" = 1 ]
  saas_acme_image="ghcr.io/letsencrypt/pebble:2.10.1@sha256:ddf230642b1a584f519f32e347de1b05a6e4c1f6c35c1863b33effeab5f78199"
  saas_acme_container="$(docker create --network none --platform "linux/$saas_systemd_arch" "$saas_acme_image")"
  docker cp "$saas_acme_container:/app" "$saas_systemd_fixture/pebble"
  chmod 0755 "$saas_systemd_fixture/pebble"
  docker rm "$saas_acme_container" >/dev/null
  saas_acme_container=""
fi
CGO_ENABLED=0 GOOS=linux GOARCH="$saas_systemd_arch" go test -c -o "$saas_systemd_fixture/executor.test" ./internal/executor
CGO_ENABLED=0 GOOS=linux GOARCH="$saas_systemd_arch" go build -o "$saas_systemd_fixture/saas-site" ./cmd/saas-site
saas_foreign_client=0
saas_source_mount=()
if [ -n "${OPSVIEW_SAAS_TEST_CLIENT_REPO:-}" ]; then
  [ "${OPSVIEW_SAAS_SYSTEMD_FULL:-0}" = 1 ]
  [ "${OPSVIEW_SAAS_SYSTEMD_ACME:-0}" = 1 ]
  (cd "$OPSVIEW_SAAS_TEST_CLIENT_REPO" && CGO_ENABLED=0 GOOS=linux GOARCH="$saas_systemd_arch" go test -c -o "$saas_systemd_fixture/saas-publication.test" ./internal/deployment)
  saas_foreign_client=1
  saas_systemd_test='^TestSaaSManagedWorkflowSystemd$'
fi
if [ "${OPSVIEW_SAAS_TEST_MYSQL_MESSAGES:-0}" = 1 ]; then
  [ "${OPSVIEW_SAAS_SYSTEMD_MYSQL:-0}" = 1 ]
  CGO_ENABLED=0 GOOS=linux GOARCH="$saas_systemd_arch" go test -c -o "$saas_systemd_fixture/message.test" ./internal/saasruntime
fi
if [ -n "${OPSVIEW_SAAS_TEST_PUBLIC_FIXTURE:-}" ]; then
  [ "$saas_foreign_client" = 1 ]
  [ -f "$OPSVIEW_SAAS_TEST_PUBLIC_FIXTURE/fixture.json" ]
  saas_source_mount=(--mount "type=bind,source=$OPSVIEW_SAAS_TEST_PUBLIC_FIXTURE,target=/site-fixture,readonly")
fi
docker run -d --name "$saas_systemd_container" --network none --privileged --cgroupns private \
  --add-host full-workflow.opsview.invalid:192.0.2.40 \
  --add-host full-workflow.opsview.invalid:2001:db8::40 \
  --add-host handoff-target.opsview.invalid:192.0.2.40 \
  --add-host handoff-hold.opsview.invalid:192.0.2.40 \
  --add-host handoff-hold-alias.opsview.invalid:192.0.2.40 \
  --add-host replacement-workflow.opsview.invalid:192.0.2.40 \
  --add-host replacement-workflow.opsview.invalid:2001:db8::40 \
  --add-host secondary-workflow.opsview.invalid:192.0.2.40 \
  --add-host secondary-workflow.opsview.invalid:2001:db8::40 \
  --add-host other-node.opsview.invalid:192.0.2.41 \
  --add-host workflow-edge.opsview.invalid:127.0.0.1 \
  --add-host workflow-oss-edge.opsview.invalid:127.0.0.1 \
  --tmpfs /run --tmpfs /run/lock --mount "type=bind,source=$saas_systemd_fixture,target=/fixture,readonly" \
  ${saas_source_mount[@]+"${saas_source_mount[@]}"} "$saas_systemd_image" >/dev/null
for attempt in {1..15}; do
  if docker exec "$saas_systemd_container" systemctl show --property=Version 2>/dev/null; then break; fi
  if [ "$attempt" -eq 15 ]; then docker logs --tail 20 "$saas_systemd_container"; exit 1; fi
  sleep 1
done
docker exec "$saas_systemd_container" install -D -o root -g root -m 0755 /fixture/saas-site /opt/opsview/bin/opsview-saas-site
if [ "${OPSVIEW_SAAS_SYSTEMD_FULL:-0}" = 1 ]; then
  docker exec "$saas_systemd_container" systemctl stop nginx.service
  docker exec "$saas_systemd_container" ip address add 192.0.2.40/32 dev lo
  docker exec "$saas_systemd_container" ip -6 address add 2001:db8::40/128 dev lo nodad
fi
saas_mysql_args=()
if [ "${OPSVIEW_SAAS_SYSTEMD_MYSQL:-0}" = 1 ]; then
  [ "${OPSVIEW_SAAS_SYSTEMD_FULL:-0}" = 1 ]
  saas_systemd_mysql="$saas_systemd_container-mysql"
  saas_mysql_password="$(openssl rand -hex 24)"
  docker run -d --name "$saas_systemd_mysql" --network "container:$saas_systemd_container" \
    --platform "linux/$saas_systemd_arch" -e MYSQL_ROOT_PASSWORD="$saas_mysql_password" \
    mysql:8.4.8 --bind-address=127.0.0.1 --mysqlx=OFF >/dev/null
  docker exec "$saas_systemd_container" install -d -o root -g root -m 0755 /opt/fixture-mysql
  for binary in mysql mysqldump; do
    docker cp -L "$saas_systemd_mysql:/usr/bin/$binary" "$saas_systemd_fixture/$binary"
    docker exec "$saas_systemd_container" install -o root -g root -m 0755 "/fixture/$binary" "/opt/fixture-mysql/$binary"
  done
  docker cp -L "$saas_systemd_mysql:/lib64/libncurses.so.6" "$saas_systemd_fixture/libncurses.so.6"
  docker exec "$saas_systemd_container" install -o root -g root -m 0644 /fixture/libncurses.so.6 /usr/local/lib/libncurses.so.6
  docker exec "$saas_systemd_container" ldconfig
  docker exec "$saas_systemd_container" /opt/fixture-mysql/mysql --version
  saas_mysql_args=(-e "OPSVIEW_TEST_MYSQL_PASSWORD=$saas_mysql_password" -e OPSVIEW_TEST_MYSQL_CLIENT_DIR=/opt/fixture-mysql)
  if [ "${OPSVIEW_SAAS_MYSQL_HANDOFF_ONLY:-0}" = 1 ] || [ "${OPSVIEW_SAAS_TEST_DOMAIN_PREPARE_MYSQL:-0}" = 1 ]; then
    saas_handoff_mysql_target="$saas_systemd_container-mysql-target"
    saas_handoff_mysql_password="$(openssl rand -hex 24)"
    docker run -d --name "$saas_handoff_mysql_target" --network "container:$saas_systemd_container" \
      --platform "linux/$saas_systemd_arch" -e MYSQL_ROOT_PASSWORD="$saas_handoff_mysql_password" \
      mysql:8.4.8 --bind-address=127.0.0.1 --port=3307 --mysqlx=OFF >/dev/null
    saas_mysql_args+=(-e "OPSVIEW_TEST_MYSQL_HANDOFF_TARGET_PASSWORD=$saas_handoff_mysql_password")
  fi
fi
saas_bound_args=()
if [ "${OPSVIEW_SAAS_TEST_BOUND_PAIRING:-0}" = 1 ]; then
  [ "$saas_foreign_client" = 1 ] && [ "${OPSVIEW_SAAS_TEST_PAIRED_PUBLISH:-0}" = 1 ]
  saas_bound_args+=(-e OPSVIEW_SAAS_TEST_BOUND_PAIRING=1)
fi
if [ -n "${OPSVIEW_SAAS_TEST_CADDY_BINARY:-}" ]; then
  docker cp "$OPSVIEW_SAAS_TEST_CADDY_BINARY" "$saas_systemd_container:/tmp/caddy-fixture"
  docker exec "$saas_systemd_container" chmod 0755 /tmp/caddy-fixture
  saas_bound_args+=(-e OPSVIEW_TEST_SYSTEM_CADDY=/tmp/caddy-fixture)
fi
if ! docker exec ${saas_mysql_args[@]+"${saas_mysql_args[@]}"} ${saas_bound_args[@]+"${saas_bound_args[@]}"} -e "OPSVIEW_SAAS_FOREIGN_CLIENT_FIXTURE=$saas_foreign_client" -e OPSVIEW_SAAS_TEST_PAIRED_PUBLISH="${OPSVIEW_SAAS_TEST_PAIRED_PUBLISH:-0}" -e "OPSVIEW_SAAS_MANAGED_CDN_FIXTURE=$saas_managed_cdn_fixture" -e OPSVIEW_SAAS_TEST_DOMAIN_PREPARE_MYSQL="${OPSVIEW_SAAS_TEST_DOMAIN_PREPARE_MYSQL:-0}" -e OPSVIEW_SAAS_TEST_DOMAIN_SWITCH="${OPSVIEW_SAAS_TEST_DOMAIN_SWITCH:-0}" -e OPSVIEW_SAAS_TEST_LIVE_MYSQL_SITE="${OPSVIEW_SAAS_TEST_LIVE_MYSQL_SITE:-0}" -e OPSVIEW_SAAS_TEST_DETACH="${OPSVIEW_SAAS_TEST_DETACH:-0}" -e OPSVIEW_SAAS_TEST_LOST_TREE="${OPSVIEW_SAAS_TEST_LOST_TREE:-0}" -e OPSVIEW_SAAS_TEST_SOURCE_DOMAIN_SEAL="${OPSVIEW_SAAS_TEST_SOURCE_DOMAIN_SEAL:-0}" -e OPSVIEW_SAAS_TEST_SOURCE_HANDOFF="${OPSVIEW_SAAS_TEST_SOURCE_HANDOFF:-0}" -e OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE=isolated-container -e OPSVIEW_SAAS_NGINX_TEST_BINARY=/usr/sbin/nginx \
  "$saas_systemd_container" /fixture/executor.test -test.v -test.run "$saas_systemd_test"; then
  if [ -n "$saas_systemd_mysql" ]; then docker logs --tail 25 "$saas_systemd_mysql"; fi
  if [ -n "$saas_handoff_mysql_target" ]; then docker logs --tail 25 "$saas_handoff_mysql_target"; fi
  exit 1
fi
if [ "${OPSVIEW_SAAS_TEST_MYSQL_MESSAGES:-0}" = 1 ]; then
  docker exec "${saas_mysql_args[@]}" -e OPSVIEW_SAAS_MYSQL_MESSAGE_FIXTURE=isolated-container "$saas_systemd_container" \
    /fixture/message.test -test.v -test.run '^TestLiveMySQLMessageOutbox$'
fi
