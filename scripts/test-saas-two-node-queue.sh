#!/usr/bin/env bash
# Opt-in cross-repository regression: two disposable Linux nodes, each with
# its own panel store, systemd, Web server, Pebble and machine TLS identity.
set -euo pipefail
: "${OPSVIEW_SAAS_TEST_QUEUE_REPO:?set to the SaaS repository}"
cd "$(dirname "$0")/../server"
queue_dir="$(mktemp -d /tmp/opsview-saas-queue.XXXXXX)"
queue_name="$(basename "$queue_dir")"
queue_one="$queue_name-one"
queue_two="$queue_name-two"
queue_pebble=""
queue_mysql=""
queue_source_mysql=""
handoff_mode="${OPSVIEW_SAAS_TEST_QUEUE_HANDOFF:-0}"
case "$handoff_mode" in 0|1|mysql|domains|domains-mysql) ;; *) exit 1 ;; esac
cleanup() {
  set +e
  if [ -n "$queue_pebble" ]; then docker rm -f "$queue_pebble" >/dev/null 2>&1; fi
  if [ -n "$queue_source_mysql" ]; then docker rm -fv "$queue_source_mysql" >/dev/null 2>&1; fi
  if [ -n "$queue_mysql" ]; then docker rm -fv "$queue_mysql" >/dev/null 2>&1; fi
  docker rm -f "$queue_one" "$queue_two" >/dev/null 2>&1
  rm -rf -- "$queue_dir"
}
trap cleanup EXIT
img="${OPSVIEW_SAAS_SYSTEMD_IMAGE:-opsview-managed-runtime:acceptance}"
arch="$(docker image inspect --format '{{.Architecture}}' "$img")"
case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac
mkdir -m 700 "$queue_dir/bin" "$queue_dir/one" "$queue_dir/two" "$queue_dir/peers"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$queue_dir/bin/executor.test" ./internal/executor
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$queue_dir/bin/saas-site" ./cmd/saas-site
queue_caddy_node="${OPSVIEW_SAAS_QUEUE_CADDY_NODE:-}"
if [ -n "$queue_caddy_node" ]; then
  case "$queue_caddy_node" in one|two) ;; *) exit 1 ;; esac
  install -m 0755 "${OPSVIEW_SAAS_QUEUE_CADDY_BINARY:?set to the OpsView Caddy binary for the fixture architecture}" "$queue_dir/bin/caddy"
fi
queue_pebble="$(docker create --network none --platform "linux/$arch" ghcr.io/letsencrypt/pebble:2.10.1@sha256:ddf230642b1a584f519f32e347de1b05a6e4c1f6c35c1863b33effeab5f78199)"
docker cp "$queue_pebble:/app" "$queue_dir/bin/pebble"
chmod 0755 "$queue_dir/bin/pebble"
docker rm "$queue_pebble" >/dev/null
queue_pebble=""
start() {
  local label="$1" name="$2" domain="$3"
  local handoff_args=()
  if [ "$handoff_mode" != 0 ]; then
    handoff_args=(--mount "type=bind,source=$queue_dir/peers,target=/queue-peers")
    if [ "$label" = two ]; then
      handoff_args+=(--add-host full-workflow.opsview.invalid:192.0.2.40 --add-host full-workflow.opsview.invalid:2001:db8::40)
    fi
  fi
  if [ "$handoff_mode" = domains ] || [ "$handoff_mode" = domains-mysql ]; then
    handoff_args+=(--add-host handoff-queue-alias.opsview.invalid:192.0.2.40 --add-host handoff-queue-alias.opsview.invalid:2001:db8::40)
  fi
  docker run -d --name "$name" --network bridge --dns 127.0.0.1 --privileged --cgroupns private \
    --publish 127.0.0.1::9443 --publish 127.0.0.1::443 \
    --add-host "host.docker.internal:host-gateway" --add-host "$domain:192.0.2.40" --add-host "$domain:2001:db8::40" \
    --tmpfs /run --tmpfs /run/lock \
    ${handoff_args[@]+"${handoff_args[@]}"} \
    --mount "type=bind,source=$queue_dir/bin,target=/fixture,readonly" \
    --mount "type=bind,source=$queue_dir/$label,target=/queue-handoff" "$img" >/dev/null
  for attempt in {1..18}; do
    if docker exec "$name" systemctl show --property=Version >/dev/null 2>&1; then break; fi
    if [ "$attempt" -eq 18 ]; then docker logs --tail 25 "$name"; return 1; fi
    sleep 1
  done
  docker exec "$name" systemctl stop nginx.service
  docker exec "$name" ip address add 192.0.2.40/32 dev lo
  docker exec "$name" ip -6 address add 2001:db8::40/128 dev lo nodad
  docker exec "$name" install -D -o root -g root -m 0755 /fixture/saas-site /opt/opsview/bin/opsview-saas-site
}
start one "$queue_one" full-workflow.opsview.invalid
start two "$queue_two" second-workflow.opsview.invalid
start_mysql() {
  local name="$1" node="$2" password="$3"
  docker run -d --name "$name" --network "container:$node" \
    --platform "linux/$arch" -e MYSQL_ROOT_PASSWORD="$password" \
    mysql:8.4.8 --bind-address=127.0.0.1 --mysqlx=OFF >/dev/null
}
install_clients() {
  local node="$1"
  docker exec "$node" install -d -o root -g root -m 0755 /opt/fixture-mysql
  for binary in mysql mysqldump; do
    docker exec "$node" install -o root -g root -m 0755 "/fixture/$binary" "/opt/fixture-mysql/$binary"
  done
  docker exec "$node" install -o root -g root -m 0644 /fixture/libncurses.so.6 /usr/local/lib/libncurses.so.6
  docker exec "$node" ldconfig
}
if [ "${OPSVIEW_SAAS_TEST_QUEUE_MYSQL:-0}" = 1 ] || [ "$handoff_mode" = mysql ] || [ "$handoff_mode" = domains-mysql ]; then
  queue_mysql="$queue_name-mysql"
  queue_db_password="$(openssl rand -hex 24)"
  start_mysql "$queue_mysql" "$queue_two" "$queue_db_password"
  for binary in mysql mysqldump; do
    docker cp -L "$queue_mysql:/usr/bin/$binary" "$queue_dir/bin/$binary"
  done
  docker cp -L "$queue_mysql:/lib64/libncurses.so.6" "$queue_dir/bin/libncurses.so.6"
  install_clients "$queue_two"
fi
if [ "$handoff_mode" = mysql ] || [ "$handoff_mode" = domains-mysql ]; then
  queue_source_mysql="$queue_name-source-mysql"
  queue_source_password="$(openssl rand -hex 24)"
  start_mysql "$queue_source_mysql" "$queue_one" "$queue_source_password"
  install_clients "$queue_one"
fi
run_node() {
  local db_args=()
  local password=""
  if [ "$1" = two ] && [ -n "$queue_mysql" ]; then password="$queue_db_password"; fi
  if [ "$1" = one ] && [ -n "$queue_source_mysql" ]; then password="$queue_source_password"; fi
  if [ -n "$password" ]; then
    db_args=(-e "OPSVIEW_TEST_MYSQL_PASSWORD=$password" -e OPSVIEW_TEST_MYSQL_CLIENT_DIR=/opt/fixture-mysql)
    if [ "$handoff_mode" != domains ]; then db_args+=(-e OPSVIEW_SAAS_TEST_LIVE_MYSQL_SITE=1); fi
  fi
  local web_args=()
  if [ "$queue_caddy_node" = "$1" ]; then
    web_args=(-e OPSVIEW_TEST_SYSTEM_CADDY=/fixture/caddy)
  fi
  docker exec ${db_args[@]+"${db_args[@]}"} ${web_args[@]+"${web_args[@]}"} -e "OPSVIEW_SAAS_QUEUE_NODE=$1" -e OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE=isolated-container \
    -e "OPSVIEW_SAAS_TEST_QUEUE_SLOW_RENDER=${OPSVIEW_SAAS_TEST_QUEUE_SLOW_RENDER:-0}" \
    -e "OPSVIEW_SAAS_TEST_QUEUE_HANDOFF=${OPSVIEW_SAAS_TEST_QUEUE_HANDOFF:-0}" \
    -e OPSVIEW_SAAS_NGINX_TEST_BINARY=/usr/sbin/nginx "$2" \
    /fixture/executor.test -test.v -test.run '^TestSaaSManagedWorkflowSystemd$'
}
run_node one "$queue_one" >"$queue_dir/one.log" 2>&1 &
pid_one=$!
run_node two "$queue_two" >"$queue_dir/two.log" 2>&1 &
pid_two=$!
for attempt in {1..45}; do
  if [ -s "$queue_dir/one/node-id" ] && [ -s "$queue_dir/two/node-id" ]; then break; fi
  if ! kill -0 "$pid_one" "$pid_two" 2>/dev/null || [ "$attempt" -eq 45 ]; then
    cat "$queue_dir/one.log" "$queue_dir/two.log"
    exit 1
  fi
  sleep 1
done
test_timeout=20m
if [ "$handoff_mode" = domains ] || [ "$handoff_mode" = domains-mysql ]; then test_timeout=32m; fi
if [ "${OPSVIEW_SAAS_TEST_QUEUE_SLOW_RENDER:-0}" = 1 ]; then test_timeout=42m; fi
export SAAS_3051_QUEUE_FIXTURE="$queue_dir"
export SAAS_3051_QUEUE_MACHINE_ONE="$(docker port "$queue_one" 9443/tcp)"
export SAAS_3051_QUEUE_MACHINE_TWO="$(docker port "$queue_two" 9443/tcp)"
export SAAS_3051_QUEUE_INGRESS_ONE="$(docker port "$queue_one" 443/tcp)"
export SAAS_3051_QUEUE_INGRESS_TWO="$(docker port "$queue_two" 443/tcp)"
test_status=0
(cd "$OPSVIEW_SAAS_TEST_QUEUE_REPO" && go test -count=1 -timeout="$test_timeout" -v ./internal/httpapi -run '^TestLocalWebman3051TwoNodeQueue$') || test_status=$?
touch "$queue_dir/one/stop" "$queue_dir/two/stop"
wait "$pid_one" || test_status=1
wait "$pid_two" || test_status=1
cat "$queue_dir/one.log" "$queue_dir/two.log"
exit "$test_status"
