#!/usr/bin/env bash
# Run the offline-CA interop check in a prepared, one-use Debian root.
# This deliberately has no external ingress and installs no host packages.
set -euo pipefail
umask 077
[[ ${EUID:-1} == 0 && $(uname -sm) == 'Linux x86_64' ]]
workspace=$(realpath "${1:?private rootfs workspace required}")
[[ "$workspace" =~ ^/var/tmp/opsview-saas-online\.[A-Za-z0-9]+$ ]]
[[ $(stat -c '%u:%a' "$workspace") == '0:700' ]]
root="$workspace/rootfs"
evidence="$workspace/evidence"
nspawn="$workspace/tools/usr/bin/systemd-nspawn"
for dir in "$root" "$workspace/fixture" "$workspace/public" "$evidence"; do
  [[ -d "$dir" && ! -L "$dir" ]]
done
[[ -x "$nspawn" && -f "$root/etc/debian_version" && -x "$root/usr/sbin/nginx" ]]
[[ $(stat -c '%u:%g' "$root") == '0:0' ]]
# This directory becomes "/" in the container. Unprivileged Nginx
# workers and the site service need traversal; the outer directory is private.
chmod 0755 "$root"
[[ ! -e "$evidence/acceptance.log" && ! -e "$evidence/exit-code" ]]
for bin in executor.test saas-publication.test saas-site pebble; do
  [[ -x "$workspace/fixture/$bin" && ! -L "$workspace/fixture/$bin" ]]
done
[[ -f "$workspace/public/fixture.json" ]]

install -d -m 0755 "$root/opt/opsview/bin" "$root/etc/systemd/system/multi-user.target.wants" "$root/www/wwwroot"
install -m 0755 "$workspace/fixture/saas-site" "$root/opt/opsview/bin/opsview-saas-site"
systemctl --root="$root" mask nginx.service >/dev/null
cat > "$root/etc/hosts" <<'HOSTS'
127.0.0.1 localhost
::1 localhost ip6-localhost ip6-loopback
192.0.2.40 full-workflow.opsview.invalid replacement-workflow.opsview.invalid
2001:db8::40 full-workflow.opsview.invalid replacement-workflow.opsview.invalid
192.0.2.41 other-node.opsview.invalid
HOSTS
cat > "$root/opt/opsview/bin/run-saas-acceptance" <<'RUN'
#!/bin/bash
set -euo pipefail
umask 077
finish() {
  code=$?
  printf '%s\n' "$code" > /fixture-output/exit-code
  sync -f /fixture-output
  systemctl poweroff --no-block || :
  exit "$code"
}
trap finish EXIT
test -z "$(ip route show default)"
test -z "$(ip -6 route show default)"
test "$(ip -o link show | wc -l)" = 1
ip link set lo up
ip address add 192.0.2.40/32 dev lo
ip -6 address add 2001:db8::40/128 dev lo nodad
# Match the installed system services. The outer workspace and evidence
# still use explicit private modes.
umask 022
OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE=isolated-container OPSVIEW_SAAS_NGINX_TEST_BINARY=/usr/sbin/nginx \
OPSVIEW_SAAS_FOREIGN_CLIENT_FIXTURE=1 OPSVIEW_SAAS_FOREIGN_CLIENT_OFFLINE=1 \
  /fixture/executor.test -test.v -test.timeout=4m -test.run '^TestSaaSManagedWorkflowSystemd$'
RUN
chmod 0755 "$root/opt/opsview/bin/run-saas-acceptance"
cat > "$root/etc/systemd/system/saas-interop-acceptance.service" <<'UNIT'
[Unit]
Description=Offline OpsView and SaaS interop fixture
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/opt/opsview/bin/run-saas-acceptance
StandardOutput=append:/fixture-output/acceptance.log
StandardError=inherit
TimeoutStartSec=260

[Install]
WantedBy=multi-user.target
UNIT
link="$root/etc/systemd/system/multi-user.target.wants/saas-interop-acceptance.service"
if [[ -L "$link" ]]; then
  [[ $(readlink "$link") == ../saas-interop-acceptance.service ]]
else
  ln -s ../saas-interop-acceptance.service "$link"
fi

unit="opsview-saas-interop-${workspace##*.}"
systemd-run --quiet --wait --pipe --collect --unit="$unit" \
  --property=Delegate=yes --property=MemoryMax=1536M --property=CPUQuota=150% \
  --property=TasksMax=256 --property=RuntimeMaxSec=6min \
  "$nspawn" -D "$root" -M "$unit" --boot --keep-unit --private-network --settings=no \
  --register=no --link-journal=no --resolv-conf=off \
  --bind-ro="$workspace/fixture:/fixture" --bind-ro="$workspace/public:/site-fixture" \
  --bind="$evidence:/fixture-output" > "$evidence/boot.log" 2>&1
cat "$evidence/acceptance.log"
[[ "$(cat "$evidence/exit-code")" == 0 ]]
