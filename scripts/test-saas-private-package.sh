#!/usr/bin/env bash
# Run an already verified archive in a disposable loopback-only panel.
set -euo pipefail
umask 077
archive=$(realpath "${1:?absolute path to OpsView private package}")
test -f "$archive"
fixture=$(mktemp -d "${TMPDIR:-/var/tmp}/opsview-package-smoke.XXXXXXXX")
panel_pid=
trap 'if [ -n "$panel_pid" ]; then kill "$panel_pid" 2>/dev/null || true; wait "$panel_pid" 2>/dev/null || true; fi; rm -rf -- "$fixture"' EXIT
cd "$fixture"
tar -xzf "$archive"
mkdir panel managed
launcher=()
if [[ $EUID == 0 ]]; then
  chmod o+x . bin bin/opsview
  chown nobody panel managed
  launcher=(runuser -u nobody --)
fi
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
"${launcher[@]}" "$fixture/bin/opsview" admin-init --data "$fixture/panel" > fixture-login.json
"${launcher[@]}" "$fixture/bin/opsview" serve --listen "127.0.0.1:$port" --data "$fixture/panel" --root "$fixture/managed" --socket "$fixture/isolated.sock" >panel.log 2>&1 &
panel_pid=$!
for attempt in {1..24}; do
  if [ -r panel/panel.pem ] && curl --silent --fail --cacert panel/panel.pem "https://127.0.0.1:$port/api/v1/health" >/dev/null; then break; fi
  if [ "$attempt" -eq 24 ]; then printf 'Isolated panel did not become ready\n' >&2; exit 1; fi
  sleep 0.25
done
python3 - "$port" <<'PY'
import base64, http.cookiejar, json, os, secrets, socket, ssl, subprocess, sys, urllib.request
port = int(sys.argv[1])
origin = f"https://127.0.0.1:{port}"
prefix = origin + "/api/v1"
credentials = json.load(open('fixture-login.json', encoding='utf-8'))
https = urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile='panel/panel.pem'))
browser = urllib.request.build_opener(https, urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
csrf = ''
def api(path, method='GET', data=None):
    data = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(prefix+path, data=data, method=method, headers={'Content-Type':'application/json','X-CSRF-Token':csrf,'Origin':origin})
    try:
        with browser.open(req, timeout=5) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path} returned HTTP {e.code}") from None
version = open('VERSION', encoding='utf-8').read().strip()
assert api('/health')['version'] == version.removeprefix('v')
csrf = api('/auth/login','POST',credentials)['csrf']
settings = api('/settings/saas')
assert not settings['enabled'] and not settings['listening']
with socket.socket() as s:
    s.bind(('127.0.0.1',0))
    machine_port=s.getsockname()[1]
endpoint=f'https://127.0.0.1:{machine_port}'
state=api('/settings/saas','PUT',{'enabled':True,'listen':f'127.0.0.1:{machine_port}','endpoint':endpoint,'sources':['127.0.0.1/32'],'publish':False,'version':settings['version'],'password':credentials['password']})
assert state['listening'] and state['endpoint']==endpoint
raw=api('/settings/saas/credentials','POST',{'action':'generate','mode':'read','password':credentials['password']})['credential']
code=raw.split('.')[1]
code=json.loads(base64.urlsafe_b64decode(code+'='*((-len(code))%4)))
assert code['endpoint']==endpoint and code['node']==state['node']
subprocess.run(['openssl','req','-new','-newkey','ed25519','-nodes','-keyout','fixture.key','-out','fixture.csr','-outform','DER','-subj','/CN=fixture'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
csr=base64.urlsafe_b64encode(open('fixture.csr','rb').read()).decode().rstrip('=')
ctx=ssl.create_default_context(cafile='panel/saas-integration/server.crt')
ctx.set_alpn_protocols(['opsview-saas-pair/1'])
with ctx.wrap_socket(socket.create_connection(('127.0.0.1',machine_port),timeout=5),server_hostname='127.0.0.1') as tls:
    assert tls.selected_alpn_protocol() == 'opsview-saas-pair/1'
    tls.sendall(json.dumps({'token':code['token'],'request':secrets.token_hex(16),'csr':csr}).encode()+b'\n')
    reply=json.loads(tls.makefile().readline())
assert reply['certificate'] and reply['principal']
open('fixture.crt','w').write(reply['certificate'])
machine=ssl.create_default_context(cafile='panel/saas-integration/server.crt')
machine.load_cert_chain('fixture.crt','fixture.key')
with urllib.request.urlopen(endpoint+'/api/v1/integrations/saas/node',context=machine,timeout=5) as r:
    node=json.load(r)
assert node['node_id']==settings['node'] and node['capabilities']==['node.read']
api('/settings/saas/credentials','POST',{'action':'revoke','principal':reply['principal'],'password':credentials['password']})
try:
    urllib.request.urlopen(endpoint+'/api/v1/integrations/saas/node',context=machine,timeout=5)
except urllib.error.HTTPError as e:
    assert e.code==403
else:
    raise AssertionError('revoked machine still permitted')
client = os.environ.get('OPSVIEW_TEST_SAAS_PAIRING_CLIENT')
if client:
    other = api('/settings/saas/credentials','POST',{'action':'generate','mode':'read','password':credentials['password']})['credential']
    with open('saas-client-credential', 'w', encoding='utf-8') as out:
        out.write(other)
    subprocess.run([client, '-test.v', '-test.run=^TestOpsViewPairingInterop$'], check=True, env={
        **os.environ, 'SAAS_TEST_OPSVIEW_PAIRING_FILE': os.path.abspath('saas-client-credential'),
    })
api('/auth/logout','POST',{})
assert not api('/auth')['authenticated']
print(f"Isolated amd64 OpsView {version}: panel, pairing, read scope, revocation and logout passed")
PY
