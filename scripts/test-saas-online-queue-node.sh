#!/usr/bin/env bash
# Runs one disposable Debian node with no routed network. Use SSH forwarding
# for the machine API. The opt-in public fixture forwards only HTTP/HTTPS
# to that node and only the approved ACME host out. No host Nginx, DNS or DB changes.
set -euo pipefail
umask 077
test "$(id -u)" = 0
base=$(realpath "${1:?prepared private Debian workspace}")
run=$(realpath "${2:?new private queue workspace}")
[[ "$base" =~ ^/var/tmp/opsview-saas-online\.[A-Za-z0-9]+$ ]]
[[ "$run" =~ ^/var/tmp/opsview-saas-queue-remote\.[A-Za-z0-9]+$ ]]
[[ $(stat -c '%u:%a' "$base") == 0:700 && $(stat -c '%u:%a' "$run") == 0:700 ]]
nspawn="$base/tools/usr/bin/systemd-nspawn"
[[ -x "$nspawn" && -d "$base/rootfs" && ! -L "$base/rootfs" ]]
[[ -z "$(findmnt -rn -o TARGET | awk -v b="$base/rootfs" '$0==b || index($0,b"/")==1')" ]]
[[ ! -e "$run/rootfs" && ! -e "$run/result" && ! -e "$run/queue" ]]
for executable in executor.test saas-site; do
  test -x "$run/fixture/$executable"
  test ! -L "$run/fixture/$executable"
done
public="${OPSVIEW_SAAS_PUBLIC_QUEUE:-0}"
if [[ "$public" == 1 ]]; then
  abort_public() { printf '%s\n' "$1" >&2; exit 1; }
  [[ "${OPSVIEW_SAAS_PUBLIC_ACME_CONTACT:-}" =~ ^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+$ ]]
  [[ "${OPSVIEW_SAAS_PUBLIC_LISTEN_IP:-}" =~ ^172\.29\.[0-9]{1,3}\.[0-9]{1,3}$ ]]
  listeners=$(ss -H -lnt '( sport = :80 or sport = :443 )') && [[ -z "$listeners" ]] || abort_public "test ports 80 / 443 could not be proved free"
  records=$(dig +short +time=4 +tries=1 saas.gzdzh.cn A @223.5.5.5) && [[ "$records" == 8.211.42.29 ]] || abort_public "public A record did not match the approved ingress"
  records=$(dig +short +time=4 +tries=1 saas.gzdzh.cn AAAA @223.5.5.5) && [[ -z "$records" ]] || abort_public "public AAAA lookup failed or returned an unapproved address"
  test ! -e "$run/fixture/pebble" || abort_public "the public check cannot use the test CA"
else
  test "$public" = 0
  install -m 0755 "$base/fixture/pebble" "$run/fixture/pebble"
fi
cp -a "$base/rootfs" "$run/rootfs"
root="$run/rootfs"
mkdir -m 0700 "$run/queue" "$run/result"
chmod 0755 "$root"
systemctl --root="$root" disable saas-interop-acceptance.service >/dev/null
systemctl --root="$root" mask nginx.service >/dev/null
install -m 0755 "$run/fixture/saas-site" "$root/opt/opsview/bin/opsview-saas-site"
cat > "$root/etc/hosts" <<'HOSTS'
127.0.0.1 localhost
::1 localhost ip6-localhost ip6-loopback
127.0.0.1 host.docker.internal
192.0.2.40 full-workflow.opsview.invalid
2001:db8::40 full-workflow.opsview.invalid
HOSTS
# The unprivileged site relay resolves the tunnel hostname inside the guest.
# Only this non-secret guest file needs to be readable outside root.
chmod 0644 "$root/etc/hosts"
if [[ "$public" == 1 ]]; then
  printf '%s\n' '8.211.42.29 saas.gzdzh.cn' >> "$root/etc/hosts"
  printf '%s\n' "OPSVIEW_SAAS_PUBLIC_ACME_CONTACT=$OPSVIEW_SAAS_PUBLIC_ACME_CONTACT" > "$run/fixture/public.env"
  cat > "$run/fixture/public-bridge.py" <<'PY'
import asyncio
import sys

async def transfer(reader, writer):
    try:
        while block := await reader.read(65536):
            writer.write(block)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except OSError:
        pass

async def tunnel(reader, writer, remote):
    target = None
    try:
        other, target = await remote()
        await asyncio.wait_for(asyncio.gather(transfer(reader, target), transfer(other, writer)), 120)
    except (OSError, TimeoutError):
        pass
    finally:
        if target is not None:
            target.close()
        writer.close()

async def public(reader, writer, path):
    await tunnel(reader, writer, lambda: asyncio.open_unix_connection(path))

async def acme(reader, writer):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 4)
        if head.split(b"\r\n", 1)[0] != b"CONNECT acme-v02.api.letsencrypt.org:443 HTTP/1.1":
            return
        async def connect():
            connection = await asyncio.wait_for(asyncio.open_connection("acme-v02.api.letsencrypt.org", 443), 10)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            return connection
        await tunnel(reader, writer, connect)
    except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        writer.close()

async def main(directory, bind):
    port80 = await asyncio.start_server(lambda r, w: public(r, w, directory+"/http.sock"), bind, 80)
    port443 = await asyncio.start_server(lambda r, w: public(r, w, directory+"/ingress.sock"), bind, 443)
    proxy = await asyncio.start_unix_server(acme, path=directory+"/acme.sock", limit=8192)
    async with port80, port443, proxy:
        print("public ingress and fixed ACME bridge ready", flush=True)
        await asyncio.gather(*[server.serve_forever() for server in (port80, port443, proxy)])

asyncio.run(main(*sys.argv[1:]))
PY
fi
cat > "$run/fixture/queue-bridge.py" <<'PY'
import asyncio
import os

async def pump(source, destination):
    try:
        while chunk := await source.read(65536):
            destination.write(chunk)
            await destination.drain()
        if destination.can_write_eof():
            destination.write_eof()
    except OSError:
        pass

async def visit(reader, writer, port):
    target = None
    try:
        other, target = await asyncio.open_connection('127.0.0.1', port)
        await asyncio.gather(pump(reader, target), pump(other, writer))
    except OSError:
        pass
    finally:
        if target is not None:
            target.close()
        writer.close()

async def main():
    machine = await asyncio.start_unix_server(
        lambda r, w: visit(r, w, 9443), path='/queue-handoff/machine.sock')
    ingress = await asyncio.start_unix_server(
        lambda r, w: visit(r, w, 443), path='/queue-handoff/ingress.sock')
    if os.environ.get('OPSVIEW_SAAS_PUBLIC_QUEUE') != '1':
        async def relay(reader, writer):
            target = None
            try:
                other, target = await asyncio.open_unix_connection('/queue-handoff/relay-a.sock')
                await asyncio.gather(pump(reader, target), pump(other, writer))
            except OSError:
                pass
            finally:
                if target is not None:
                    target.close()
                writer.close()
        relay_listener = await asyncio.start_server(relay, '127.0.0.1', 29551)
        async with machine, ingress, relay_listener:
            await asyncio.gather(machine.serve_forever(), ingress.serve_forever(), relay_listener.serve_forever())
        return
    async def acme(reader, writer):
        other = None
        try:
            r, other = await asyncio.open_unix_connection('/queue-handoff/acme.sock')
            await asyncio.gather(pump(reader, other), pump(r, writer))
        except OSError:
            pass
        finally:
            if other is not None:
                other.close()
            writer.close()
    http = await asyncio.start_unix_server(
        lambda r, w: visit(r, w, 80), path='/queue-handoff/http.sock')
    proxy = await asyncio.start_server(acme, '127.0.0.1', 3128)
    async with machine, ingress, http, proxy:
        await asyncio.gather(*[server.serve_forever() for server in (machine, ingress, http, proxy)])

asyncio.run(main())
PY
cat > "$root/opt/opsview/bin/run-saas-queue" <<'RUN'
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
setpriv --reuid=65534 --regid=65534 --clear-groups getent ahostsv4 host.docker.internal |
  awk '$1 == "127.0.0.1" { found=1 } END { exit !found }'
if [[ -f /fixture/public.env ]]; then
  ip address add 8.211.42.29/32 dev lo
  set -a
  source /fixture/public.env
  set +a
  export OPSVIEW_SAAS_PUBLIC_QUEUE=1 HTTPS_PROXY=http://127.0.0.1:3128
  export OPSVIEW_SAAS_PUBLIC_DOMAIN=saas.gzdzh.cn OPSVIEW_SAAS_PUBLIC_ADDRESS=8.211.42.29 OPSVIEW_SAAS_PUBLIC_DOMAIN_SUFFIX=gzdzh.cn
fi
/usr/bin/python3 /fixture/queue-bridge.py &
umask 022
OPSVIEW_SAAS_QUEUE_NODE=one OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE=isolated-container OPSVIEW_SAAS_NGINX_TEST_BINARY=/usr/sbin/nginx \
  /fixture/executor.test -test.v -test.timeout=20m -test.run '^TestSaaSManagedWorkflowSystemd$'
RUN
chmod 0755 "$root/opt/opsview/bin/run-saas-queue"
cat > "$root/etc/systemd/system/saas-queue-acceptance.service" <<'UNIT'
[Unit]
Description=Isolated OpsView SaaS publication queue node
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/opt/opsview/bin/run-saas-queue
StandardOutput=append:/fixture-output/acceptance.log
StandardError=inherit
TimeoutStartSec=1210

[Install]
WantedBy=multi-user.target
UNIT
systemctl --root="$root" enable saas-queue-acceptance.service >/dev/null
unit="opsview-saas-queue-${run##*.}"
public_bridge=
cleanup_sockets() {
  if [[ -n "$public_bridge" ]]; then
    kill "$public_bridge" 2>/dev/null || :
    wait "$public_bridge" 2>/dev/null || :
  fi
  local state socket
  state=$(systemctl show "$unit.service" --property=ActiveState --value) || return 0
  [[ "$state" = inactive || "$state" = failed ]] || return 0
  for socket in "$run/queue/"{machine,ingress,http,acme}.sock; do
    if [[ -S "$socket" && ! -L "$socket" && $(stat -c '%u' "$socket") = 0 ]]; then
      rm -f -- "$socket"
    fi
  done
}
trap cleanup_sockets EXIT
if [[ "$public" == 1 ]]; then
  /usr/bin/python3 "$run/fixture/public-bridge.py" "$run/queue" "$OPSVIEW_SAAS_PUBLIC_LISTEN_IP" > "$run/result/public-bridge.log" 2>&1 &
  public_bridge=$!
  for i in 1 2 3 4 5; do
    [[ -S "$run/queue/acme.sock" ]] && break
    kill -0 "$public_bridge"
    sleep 1
  done
  test -S "$run/queue/acme.sock"
fi
systemd-run --quiet --wait --pipe --collect --unit="$unit" \
  --property=Delegate=yes --property=MemoryMax=1536M --property=CPUQuota=150% --property=TasksMax=256 --property=RuntimeMaxSec=22min \
  "$nspawn" -D "$root" -M "$unit" --boot --keep-unit --private-network --settings=no \
  --register=no --link-journal=no --resolv-conf=off --bind-ro="$run/fixture:/fixture" \
  --bind="$run/queue:/queue-handoff" --bind="$run/result:/fixture-output" > "$run/result/boot.log" 2>&1
test "$(cat "$run/result/exit-code")" = 0
