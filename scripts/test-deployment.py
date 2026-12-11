"""Real systemd deployment regression. Never print subprocess output containing credentials."""
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import sys
import traceback
import time
import urllib.error
import urllib.request

def report_failure(kind, error, tb):
    # A public annotation gives the failing assertion location without exposing captured output.
    frames = traceback.extract_tb(tb)
    location = ' -> '.join(f'{Path(frame.filename).name}:{frame.lineno}' for frame in frames if Path(frame.filename).name == 'test-deployment.py') or 'unknown'
    message = f'{kind.__name__} at {location}'
    if isinstance(error, AssertionError) and str(error).startswith('command exit mismatch:'):
        message += ' ' + str(error)
    print('::error::' + message, flush=True)
    sys.__excepthook__(kind, error, tb)
sys.excepthook = report_failure

if os.environ.get('GITHUB_ACTIONS') != 'true' or os.geteuid() != 0:
    raise SystemExit('仅在隔离 CI root 主机运行此测试。')
assert not Path('/opt/opsview').exists() and not Path('/var/lib/opsview').exists(), 'CI host must be clean'

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / 'dist/opsview-linux-amd64'
CONFIG = Path('/etc/opsview/panel.json')
PANEL = Path('/var/lib/opsview/panel')
PORT = 18790
CTX = ssl._create_unverified_context()

def run(args, *, ok=True, data=None, user=None, env=None):
    if user:
        args = ['runuser', '-u', user, '--'] + list(map(str, args))
    result = subprocess.run(list(map(str, args)), input=data, capture_output=True, text=True, timeout=240, env=env)
    if (result.returncode == 0) != ok:
        # Do not include stdout/stderr: either may contain generated credentials.
        phase = re.findall(r'\[[1-8]/8 [^\]\r\n]+\]', result.stdout + result.stderr)
        phase = phase[-1] if phase else 'no deployment phase'
        browser_phase = re.findall(r'OPSVIEW_BROWSER_PHASE=([a-z-]+)', result.stdout + result.stderr)
        if browser_phase:
            phase += ', browser ' + browser_phase[-1]
        raise AssertionError(f'command exit mismatch: {Path(args[0]).name}, status {result.returncode}, phase {phase}')
    return result.stdout + result.stderr

def api(path, payload=None, opener=None, scheme='https', *, method=None, csrf=None):
    req = urllib.request.Request(f'{scheme}://127.0.0.1:{PORT}/api/v1/{path}',
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={'Content-Type': 'application/json', **({'X-CSRF-Token': csrf} if csrf else {})},
        method=method)
    if opener:
        response = opener.open(req)
    else:
        reader = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        if path != 'health':
            enter(reader, scheme)
        response = reader.open(req)
    with response:
        return json.load(response)

def enter(opener, scheme='https'):
    entry = (json.loads(CONFIG.read_text()) if CONFIG.exists() else {}).get('entry', '')
    if entry:
        with opener.open(f'{scheme}://127.0.0.1:{PORT}/{entry}') as response:
            assert response.status == 200

def login(username, password, scheme='https'):
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), urllib.request.HTTPCookieProcessor(jar))
    enter(opener, scheme)
    opener.csrf = api('auth/login', dict(username=username, password=password, code=''), opener, scheme)['csrf']
    return opener

def authenticated(opener, scheme='https'):
    return api('auth', opener=opener, scheme=scheme)['authenticated']

def assert_first_ip_install_http():
    address = '192.0.2.42'
    output = run(['bash', RELEASE/'deploy/install.sh', '--public-host', address])
    username = re.search(r'用户名：(ov_[a-f0-9]{12})', output).group(1)
    password = re.search(r'密码：([A-Za-z0-9_-]{32})', output).group(1)
    assert f'http://{address}:{PORT}/' in output
    assert f'https://{address}:{PORT}/' not in output
    del output
    assert json.loads(CONFIG.read_text())['protocol'] == 'http'
    assert run(['opsview', 'runtime-config', 'health-url']).strip() == f'http://127.0.0.1:{PORT}/api/v1/health'
    assert authenticated(login(username, password, 'http'), 'http')
    run(['bash', RELEASE/'deploy/update.sh'])
    assert json.loads(CONFIG.read_text())['protocol'] == 'http'
    admin = login(username, password, 'http')
    assert api('settings/saas', opener=admin, scheme='http')['bound_pairing'] is True
    override = Path('/etc/systemd/system/opsview-panel.service.d/90-test-pairing.conf')
    override.parent.mkdir(exist_ok=True)
    override.write_text('[Service]\nEnvironment=OPSVIEW_SAAS_BOUND_PAIRING=0\n')
    try:
        run(['systemctl', 'daemon-reload'])
        run(['systemctl', 'restart', 'opsview-panel.service'])
        for _ in range(30):
            try:
                settings = api('settings/saas', opener=admin, scheme='http')
                break
            except OSError:
                time.sleep(1)
        else:
            raise AssertionError('panel unavailable after disabling bound pairing')
        assert not settings.get('bound_pairing')
        assert json.loads(CONFIG.read_text())['saasBoundPairing'] is True
    finally:
        override.unlink()
        run(['systemctl', 'daemon-reload'])
        run(['systemctl', 'restart', 'opsview-panel.service'])
    print('PASS: first IP install used HTTP for the summary, health check and login, and update preserved HTTP')
    print('PASS: explicit service override disabled bound pairing and preserved the fresh install default')

if os.environ.get('OPSVIEW_DEPLOYMENT_TEST_IP_ONLY') == '1':
    assert_first_ip_install_http()
    raise SystemExit(0)

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def verify_default_panel_backups(username, password):
    backup_dir = PANEL.parent / 'panel-backups' / 'opsview-panel'
    before = set(backup_dir.glob('*.ovp'))
    run(['ov','backup'])
    cli, = set(backup_dir.glob('*.ovp')) - before
    assert cli.stat().st_uid == pwd.getpwnam('opsview').pw_uid
    assert cli.stat().st_mode & 0o777 == 0o600
    admin = login(username, password)
    listed = api('settings/backups', opener=admin)
    assert any(row['name'] == cli.name and row['storage'] == str(backup_dir) for row in listed)
    existing = {row['name'] for row in listed}
    queued = api('settings/backup', {}, admin, csrf=admin.csrf)
    for _ in range(25):
        task = api(f'tasks/{queued["id"]}', opener=admin)
        if task['state'] not in ('running', 'queued'):
            assert task['state'] == 'succeeded', 'panel backup task failed'
            break
        time.sleep(1)
    else:
        raise AssertionError('panel backup task did not finish')
    web, = [row for row in api('settings/backups', opener=admin) if row['name'] not in existing]
    assert web['storage'] == str(backup_dir)
    with admin.open(f'https://127.0.0.1:{PORT}{web["url"]}') as response:
        assert response.read() == (backup_dir / web['name']).read_bytes()
    print('PASS: default panel backups via CLI and systemd web service')
    return cli

def assert_saas_settings(username, password):
    assert Path('/usr/local/bin/ov').resolve() == Path('/opt/opsview/bin/opsview')
    assert Path('/usr/local/bin/opsview').resolve() == Path('/opt/opsview/bin/opsview')
    assert os.access('/opt/opsview/bin/opsview-saas-site', os.X_OK)
    for _ in range(20):
        try:
            if api('health')['status'] == 'ok':
                break
        except OSError:
            pass
        time.sleep(1)
    else:
        raise AssertionError('panel was unavailable before checking SaaS settings')
    admin = login(username, password)
    settings = api('settings/saas', opener=admin)
    assert settings['enabled'] is False and settings['listening'] is False
    assert settings['listen'] == '127.0.0.1:19447'
    assert re.fullmatch(r'[0-9a-f]{32}', settings['node'])
    content = dict(enabled=True, listen=settings['listen'], endpoint='https://127.0.0.1:19447',
        sources=['127.0.0.1/32'], domains=[], exact_domains=[], publish=False,
        version=settings['version'], password=password)
    try:
        api('settings/saas', content, admin, method='PUT')
    except urllib.error.HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError('SaaS settings accepted a request without CSRF')
    settings = api('settings/saas', content, admin, method='PUT', csrf=admin.csrf)
    assert settings['enabled'] and settings['listening']
    issued = api('settings/saas/credentials', dict(action='generate', mode='read', password=password), admin, csrf=admin.csrf)
    assert issued['credential'].startswith('ovsaas1.')
    assert 'credential' not in api('settings/saas', opener=admin)
    assert issued['credential'] not in run(['journalctl','-u','opsview-panel','--no-pager'])
    run(['systemctl','restart','opsview-panel.service'])
    for attempt in range(20):
        try:
            persisted = api('settings/saas', opener=admin)
            break
        except (OSError, urllib.error.HTTPError):
            time.sleep(1)
    else:
        raise AssertionError('SaaS settings were unavailable after panel restart')
    assert persisted['listening'] and persisted['node'] == settings['node']
    content.update(enabled=False, version=persisted['version'])
    settings = api('settings/saas', content, admin, method='PUT', csrf=admin.csrf)
    assert not settings['enabled'] and not settings['listening']
    with socket.socket() as listener:
        listener.settimeout(2)
        assert listener.connect_ex(('127.0.0.1', 19447)) != 0

def confirm_access(output, scheme='https'):
    token = re.search(r'#runtime-confirm=([a-f0-9]{64})',output).group(1)
    # A browser reconnects through the new listener. CI uses loopback to avoid external DNS.
    for _ in range(30):
        try:
            request = urllib.request.Request(f'{scheme}://127.0.0.1:{PORT}/api/v1/runtime/confirm',
                data=json.dumps({'token':token}).encode(),headers={'Content-Type':'application/json'})
            with urllib.request.urlopen(request,context=CTX,timeout=2) as response:
                assert json.load(response)['confirmed']
            return
        except (OSError,urllib.error.HTTPError): time.sleep(1)
    raise AssertionError('new listener could not confirm access change')

def ssl_off_menu(answer):
    import errno
    import pty
    import select
    master, slave = pty.openpty()
    proc = subprocess.Popen(['ov'], stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)
    terminal = b''

    def read_until(prompt):
        nonlocal terminal
        deadline = time.monotonic() + 15
        while prompt not in terminal.decode(errors='ignore'):
            assert time.monotonic() < deadline, 'SSL menu prompt timed out'
            ready, _, _ = select.select([master], [], [], 1)
            if ready:
                terminal += os.read(master, 4096)

    try:
        read_until('请输入编号：')
        assert '15. 关闭 SSL 证书（切换 HTTP）' in terminal.decode()
        terminal = b''
        os.write(master, b'15\n')
        read_until('[y/N]：')
        assert '关闭 SSL 后将使用 HTTP' in terminal.decode()
        terminal = b''
        os.write(master, (answer + '\n').encode())
        deadline = time.monotonic() + 15
        while True:
            assert time.monotonic() < deadline, 'SSL menu did not exit after one action'
            ready, _, _ = select.select([master], [], [], 1)
            if not ready:
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            terminal += chunk
        assert proc.wait(timeout=2) == 0
        output = terminal.decode()
        assert '用法：ov ssl' not in output
        assert '请输入编号：' not in output
        return output
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(master)

with tempfile.TemporaryDirectory() as stage:
    stage = Path(stage)
    # Reject an unrelated ov before mutating services or data.
    alien = Path('/usr/local/bin/ov')
    alien.write_text('#!/bin/sh\nexit 0\n')
    alien.chmod(0o755)
    output = run(['bash', RELEASE/'deploy/install.sh', '--public-host', 'panel.example.com'], ok=False)
    assert '命令' in output and not PANEL.exists()
    alien.unlink()

    output = run(['bash', RELEASE/'deploy/install.sh', '--public-host', 'panel.example.com'])
    assert 'OpsView 安装完成' in output
    assert 'https://panel.example.com:18790' in output
    assert 'https://<服务器' not in output
    username = re.search(r'用户名：(ov_[a-f0-9]{12})', output).group(1)
    password = re.search(r'密码：([A-Za-z0-9_-]{32})', output).group(1)
    assert output.index('[5/8') < output.index('[6/8') < output.index('[7/8') < output.index('[8/8')
    del output
    assert not (PANEL/'setup.token').exists()
    assert (PANEL/'opsview.db').stat().st_uid == pwd.getpwnam('opsview').pw_uid
    assert CONFIG.stat().st_uid == 0 and CONFIG.stat().st_mode & 0o777 == 0o644
    assert Path('/var/log/opsview').stat().st_mode & 0o777 == 0o700
    for log in Path('/var/log/opsview').glob('*.log'):
        assert log.stat().st_mode & 0o777 == 0o600
        assert password not in log.read_text() and username not in log.read_text()
    for path in PANEL.iterdir():
        if path.is_file():
            assert password.encode() not in path.read_bytes()
    assert password not in run(['journalctl','-u','opsview-panel','-u','opsview-executor','--no-pager'])
    assert run(['systemctl','show','-p','User','--value','opsview-panel']).strip() == 'opsview'
    assert Path('/run/opsview/executor.sock').is_socket()
    cert = digest(PANEL/'panel.pem')
    original_entry = json.loads(CONFIG.read_text()).get('entry', '')
    assert re.fullmatch(r'[a-f0-9]{32}', original_entry)
    entrance_result = run(['ov','entry','on'])
    rotated_entry = json.loads(CONFIG.read_text())['entry']
    assert rotated_entry != original_entry and '/' + rotated_entry in entrance_result
    assert run(['ov','entry','off']).strip() == '安全入口已关闭'
    assert not json.loads(CONFIG.read_text()).get('entry')
    run(['ov','entry','on'])
    browser_user = pwd.getpwnam(os.environ.get('SUDO_USER', 'root'))
    browser_cache = Path(browser_user.pw_dir)/'.cache/ms-playwright'
    assert browser_cache.is_dir(), 'CI Chromium cache unavailable'
    run(['node', ROOT/'scripts/test-entry-login.cjs'], data=json.dumps(dict(username=username,password=password,port=PORT)), env={**os.environ, 'PLAYWRIGHT_BROWSERS_PATH':str(browser_cache)})
    print('PASS: one browser retains secure entrance and login across HTTPS/HTTP/HTTPS')
    old = login(username, password)
    assert authenticated(old)
    assert 'ov <命令>' in run(['ov'])  # PIPE is noninteractive; never waits for a menu selection.
    run(['ov','status'])
    info = run(['ov','info'])
    assert username in info and password not in info and '密码：********' in info
    assert '/' + json.loads(CONFIG.read_text())['entry'] in info
    run(['ov','info','--public-host','ops.example.com'])
    assert json.loads(CONFIG.read_text())['publicHost'] == 'ops.example.com'
    run(['ov','init'], ok=False)
    run(['ov','status'], user='nobody', ok=False)
    run(['bash', RELEASE/'deploy/install.sh'], ok=False)

    # Username/password operations invalidate sessions; shell syntax is rejected as data.
    run(['ov','username','invalid;touch /tmp/opsview-injected'], ok=False)
    assert not Path('/tmp/opsview-injected').exists()
    username = 'ci-opsview'
    run(['ov','username',username])
    assert not authenticated(old)
    old = login(username, password)
    password = secrets.token_urlsafe(24)
    run(['ov','password','--stdin'], data=password+'\n')
    assert not authenticated(old)
    old = login(username,password)
    output = run(['ov','password','--generate'])
    password = re.search(r'新密码：([A-Za-z0-9_-]{32})',output).group(1)
    del output
    assert not authenticated(old)
    old = login(username,password)
    run(['ov','reset-2fa'],ok=False)  # no confirmation in a PIPE
    run(['ov','reset-2fa','--yes'])
    assert not authenticated(old)

    # Hidden terminal input is exercised in a real pseudo-terminal (never emitted).
    import pty
    import select
    master, slave = pty.openpty()
    proc = subprocess.Popen(['ov','password'],stdin=slave,stdout=slave,stderr=slave)
    os.close(slave)
    password = secrets.token_urlsafe(24)
    terminal = b''
    for prompt in ['新密码（','再次输入新密码：']:
        deadline = time.monotonic()+15
        while prompt not in terminal.decode(errors='ignore'):
            assert time.monotonic()<deadline, 'password prompt timed out'
            ready,_,_ = select.select([master],[],[],1)
            if ready:
                terminal += os.read(master,4096)
        # ReadPassword turns echo off before blocking; let the ioctl complete before writing.
        time.sleep(0.1)
        os.write(master,(password+'\n').encode())
    assert proc.wait(timeout=15)==0
    while select.select([master],[],[],0.1)[0]:
        try: terminal += os.read(master,4096)
        except OSError: break
    os.close(master)
    assert password.encode() not in terminal
    del terminal
    login(username,password)
    print('PASS: random login, one-time credentials, root-only ov, hidden password, session invalidation')

    # Drop-ins survive successful updates, conflicting ExecStart overrides are refused.
    dropin = Path('/etc/systemd/system/opsview-panel.service.d')
    dropin.mkdir(exist_ok=True)
    (dropin/'limits.conf').write_text('[Service]\nLimitNOFILE=65536\n')
    run(['systemctl','daemon-reload'])
    output=run(['ov','port','18880','--yes'])
    PORT = 18880
    assert json.loads(CONFIG.read_text())['port'] == PORT
    run(['bash',RELEASE/'deploy/update.sh'],ok=False) # pending access transactions block update
    confirm_access(output)
    del output
    login(username,password)
    before = CONFIG.read_bytes()
    assert '已取消' in ssl_off_menu('n')
    assert CONFIG.read_bytes() == before
    output=ssl_off_menu('y')
    confirm_access(output,'http')
    assert json.loads(CONFIG.read_text())['protocol']=='http'
    assert digest(PANEL/'panel.pem') == cert
    assert authenticated(login(username,password,'http'),'http')
    print('PASS: menu 15 SSL off, cancellation, HTTP reconnect and authenticated login, certificate preserved')
    output=run(['ov','ssl','on','--yes'])
    confirm_access(output)
    del output
    login(username,password)
    (dropin/'bad.conf').write_text('[Service]\nExecStart=\nExecStart=/bin/false\n')
    run(['systemctl','daemon-reload'])
    run(['ov','port','18881','--yes'],ok=False)
    run(['bash',RELEASE/'deploy/update.sh'],ok=False)
    (dropin/'bad.conf').unlink()
    run(['systemctl','daemon-reload'])
    occupied = socket.socket();occupied.bind(('0.0.0.0',18881));occupied.listen()
    run(['ov','port','18881','--yes'],ok=False)
    occupied.close()
    assert json.loads(CONFIG.read_text())['port'] == PORT

    # Root CLI firewall behavior is additionally tested with deterministic command fixtures.
    # Real runner UFW stays disabled unless it was already active: no SSH/firewall assumptions.
    archive = verify_default_panel_backups(username, password)
    root_archive = stage/'root-owned.ovp'
    shutil.copyfile(archive, root_archive)
    root_archive.chmod(0o600)
    run(['ov','restore','--file',root_archive])
    restored = list(Path('/var/lib/opsview').glob('restore-verified-*/panel'))
    assert restored and (restored[-1]/'opsview.db').exists()
    assert (restored[-1]/'master.key').stat().st_uid == pwd.getpwnam('opsview').pw_uid
    assert authenticated(login(username,password))
    run(['ov','restore','--file',root_archive,'--switch','--yes'])
    assert archive.is_file(), 'restore must not move the private backup directory'
    assert digest(PANEL/'panel.pem') == cert
    assert authenticated(login(username,password))
    run(['ov','panel','off'])
    assert api('health')['status'] == 'ok'
    try:
        api('auth')
        raise AssertionError('disabled web entry still accepted requests')
    except urllib.error.HTTPError as error:
        assert error.code == 503
    run(['systemctl','is-active','--quiet','opsview-panel.service'])
    run(['ov','panel','on'])
    assert authenticated(login(username,password))
    print('PASS: root-owned archive verified and restored through local CLI; web entry toggles independently of services')
    run(['ov','diagnose'])
    run(['ov','stop'])
    run(['systemctl','is-active','--quiet','opsview-executor.service'])
    run(['ov','start'])
    time.sleep(2)
    run(['bash',RELEASE/'deploy/update.sh'])
    assert (dropin/'limits.conf').exists()
    assert json.loads(CONFIG.read_text())['port'] == PORT
    login(username,password)
    config_before = CONFIG.read_bytes()
    print('PASS: configurable port, conflict rejection, preserved drop-ins and update on changed port')

    # A valid panel with a broken executor reaches service health checks, then rolls back.
    broken = stage/'broken'
    shutil.copytree(RELEASE,broken)
    shutil.copyfile('/bin/false',broken/'bin/opsview-executor')
    run(['bash',broken/'deploy/update.sh'],ok=False)
    assert CONFIG.read_bytes() == config_before
    assert digest('/opt/opsview/bin/opsview-executor') == digest(RELEASE/'bin/opsview-executor')
    assert digest('/opt/opsview/bin/opsview') == digest(RELEASE/'bin/opsview')
    assert digest(PANEL/'panel.pem') == cert
    assert Path('/usr/local/bin/ov').resolve() == Path('/opt/opsview/bin/opsview')
    assert digest('/opt/opsview/bin/opsview-install.sh') == digest(RELEASE/'bin/opsview-install.sh')
    assert (dropin/'limits.conf').exists()
    deadline=time.monotonic()+35
    while True:
        try: login(username,password);break
        except (OSError,urllib.error.URLError):
            assert time.monotonic()<deadline,'rollback health timed out'
            time.sleep(1)
    run(['ov','logs'])
    run(['ov','restart'])
    print('PASS: failed update restored services, credentials, certificate, port, ov and controlled updater')
    assert_saas_settings(username, password)
    assert '已有 SaaS 对接配置' in run(['ov','restore','--file',root_archive,'--switch','--yes'],ok=False)
    assert authenticated(login(username,password))
    print('PASS: standard package kept the native CLI and provided SaaS settings, credentials and persistence')

    import tarfile

    def legacy_release(tag):
        base = f'https://github.com/gzdzh-cn/dzh-OpsView/releases/download/{tag}/'
        asset = 'opsview-linux-amd64.tar.gz'
        with urllib.request.urlopen(base+'SHA256SUMS',timeout=60) as response:
            sums = response.read().decode()
        expected = [line.split()[0] for line in sums.splitlines() if line.split()[-1] == asset]
        assert len(expected) == 1
        package = stage/f'{tag}.tar.gz'
        with urllib.request.urlopen(base+asset,timeout=120) as response, package.open('wb') as file:
            shutil.copyfileobj(response,file)
        assert digest(package) == expected[0]
        target = stage/tag
        target.mkdir()
        with tarfile.open(package) as tar:
            tar.extractall(target,filter='data')
        return target/'opsview-linux-amd64'

    def cleanup_install():
        run(['systemctl','stop','opsview-panel.service','opsview-executor.service'])
        run(['systemctl','disable','opsview-panel.service','opsview-executor.service'])
        for unit in ('opsview-panel.service','opsview-executor.service'):
            Path('/etc/systemd/system',unit).unlink(missing_ok=True)
        shutil.rmtree('/etc/systemd/system/opsview-panel.service.d',ignore_errors=True)
        for path in ('/opt/opsview','/var/lib/opsview','/etc/opsview'):
            shutil.rmtree(path)
        for name in ('ov','opsview'):
            Path('/usr/local/bin',name).unlink(missing_ok=True)
        run(['systemctl','daemon-reload'])
        run(['systemctl','reset-failed'])

    # Upgrade the immediately preceding public version with the real package.
    previous = legacy_release('v0.1.5')
    cleanup_install()
    PORT = 18790
    output = run(['bash',previous/'deploy/install.sh','--public-host','previous.example.com'])
    username = re.search(r'用户名：(ov_[a-f0-9]{12})',output).group(1)
    password = re.search(r'密码：([A-Za-z0-9_-]{32})',output).group(1)
    del output
    assert run(['opsview','version']).strip() == '0.1.5'
    assert not Path('/opt/opsview/bin/opsview-saas-site').exists()
    previous_entry = json.loads(CONFIG.read_text())['entry']
    previous_cert = digest(PANEL/'panel.pem')
    run(['bash',RELEASE/'deploy/update.sh'])
    assert json.loads(CONFIG.read_text())['entry'] == previous_entry
    assert json.loads(CONFIG.read_text())['publicHost'] == 'previous.example.com'
    assert digest(PANEL/'panel.pem') == previous_cert
    ssl_off_menu('n')  # Exercises option 15 of the original interactive menu.
    assert_saas_settings(username, password)
    print('PASS: public v0.1.5 upgraded with its login, HTTPS, secure entrance and native ov menu intact')

    for previous_tag in ('v0.1.10', 'v0.1.11', 'v0.1.12', 'v0.1.18'):
        previous = legacy_release(previous_tag)
        cleanup_install()
        PORT = 18790
        output = run(['bash', previous/'deploy/install.sh', '--public-host', 'previous.example.com'])
        username = re.search(r'用户名：(ov_[a-f0-9]{12})', output).group(1)
        password = re.search(r'密码：([A-Za-z0-9_-]{32})', output).group(1)
        del output
        session = login(username, password)
        cert = digest(PANEL/'panel.pem')
        key = digest(PANEL/'master.key')
        old_saas = api('settings/saas', opener=session)
        content = dict(enabled=True, listen=old_saas['listen'], endpoint='https://127.0.0.1:19447',
            sources=['127.0.0.1/32'], domains=[], exact_domains=[], publish=False,
            version=old_saas['version'], password=password)
        before = api('settings/saas', content, session, method='PUT', csrf=session.csrf)
        assert before['enabled'] and before['listening']
        assert run(['opsview', 'version']).strip() == previous_tag.removeprefix('v')
        run(['bash', RELEASE/'deploy/update.sh'])
        assert authenticated(session)
        assert digest(PANEL/'panel.pem') == cert and digest(PANEL/'master.key') == key
        after = api('settings/saas', opener=session)
        assert after['enabled'] and after['listening']
        assert not after.get('bound_pairing')
        assert after['node'] == before['node'] and after['listen'] == before['listen']
        print(f'PASS: public {previous_tag} upgraded with the logged-in session, HTTPS and legacy SaaS listener intact')

    # A failed repair must restore an originally absent file as absent.
    executor = Path('/opt/opsview/bin/opsview-executor')
    panel_unit = Path('/etc/systemd/system/opsview-panel.service')
    config = CONFIG.read_bytes()
    unit = panel_unit.read_bytes()
    run(['systemctl', 'stop', 'opsview-panel.service', 'opsview-executor.service'])
    executor.unlink()
    repair = stage/'failed-repair'
    shutil.copytree(RELEASE, repair)
    (repair/'deploy/opsview-panel.service').write_text(
        unit.decode().replace('ExecStart=/opt/opsview/bin/opsview ', 'ExecStart=/bin/false # '))
    run(['bash', repair/'deploy/update.sh', '--repair'], ok=False)
    assert not executor.exists() and panel_unit.read_bytes() == unit
    assert CONFIG.read_bytes() == config and digest(PANEL/'master.key') == key
    run(['bash', RELEASE/'deploy/update.sh', '--repair'])
    assert executor.is_file() and authenticated(session)
    print('PASS: failed repair restored original files and prior absence; correct package restored service and original session')

    # Preserve the existing coverage of old initialized and uninitialized installs.
    legacy = legacy_release('v0.1.0')
    for initialized in (True,False):
        cleanup_install()
        run(['bash',legacy/'deploy/install.sh'])
        PORT=18790
        if initialized:
            username='legacy-admin'
            password=secrets.token_urlsafe(24)
            token=(PANEL/'setup.token').read_text().strip()
            assert api('auth/setup',dict(token=token,username=username,password=password))['ok']
            del token
        run(['bash',RELEASE/'deploy/update.sh','--public-host','migrated.example.com'])
        assert json.loads(CONFIG.read_text())['port']==18790
        assert json.loads(CONFIG.read_text())['publicHost']=='migrated.example.com'
        if initialized:
            login(username,password)
            run(['ov','init'],ok=False)
        else:
            assert api('auth')['setupRequired'] is True
            output=run(['ov','init'])
            username=re.search(r'用户名：(ov_[a-f0-9]{12})',output).group(1)
            password=re.search(r'密码：([A-Za-z0-9_-]{32})',output).group(1)
            del output
            login(username,password)
            assert not (PANEL/'setup.token').exists()
    print('PASS: actual v0.1.0 migration preserved administrator and uninitialized setup with explicit ov init')

    cleanup_install()
    PORT = 18790
    assert_first_ip_install_http()
