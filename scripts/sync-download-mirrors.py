#!/usr/bin/env python3
"""Inventory pinned downloads, mirror exact bytes, and verify anonymous access.
Tokens are read from environment or token files, never command arguments/logs.
"""
import argparse
import fcntl
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / 'server/internal/downloadsource/mirrors.json'
GH_REPO = 'gzdzh-cn/dzh-OpsView'
GE_REPO = 'gzdzh_cn/dzh-ops-view'
MIRROR_TAG = 'software-downloads-v0.1.23'
MAX_BYTES = 2 << 30
CHUNK_BYTES = 64 << 20
SINGLE_BYTES = 90 << 20
REPO_BYTES = 900 << 20
ROOT_SOFTWARE_BYTES = 512 << 20

class MirrorError(Exception):
    pass

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != 'https':
            raise MirrorError('refused non-HTTPS redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)

OPENER = urllib.request.build_opener(HTTPSOnly())

def https(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != 'https' or not u.hostname or u.username or u.password:
        raise MirrorError('invalid HTTPS download address')
    return url

def inventory():
    found = set()
    def walk(value):
        if isinstance(value, dict):
            source = value.get('source') or value.get('workerUrl')
            digest = value.get('sha256')
            if isinstance(source, str) and source and isinstance(digest, str):
                add(source, digest)
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)
    def add(source, digest):
        https(source)
        if not re.fullmatch('[a-f0-9]{64}', digest):
            raise MirrorError('invalid pinned download digest')
        found.add((source, digest))
    for name in ['versions.json', 'extensions.json', 'plugins.json']:
        walk(json.loads((ROOT / 'server/internal/catalog' / name).read_text()))
    for name, url_constant, hash_constant in [('caddy.go', 'caddyGoSource', 'caddyGoSHA256'), ('nginx_legacy.go', 'nginxPCRESource', 'nginxPCRESHA256'), ('mysql_compat.go', 'sourceURL', 'digest')]:
        text = (ROOT / 'server/internal/executor' / name).read_text()
        source = re.search(r'const '+url_constant+r' = "([^"]+)"', text).group(1)
        digest = re.search(r'const '+hash_constant+r' = "([a-f0-9]{64})"', text).group(1)
        add(source, digest)
        if name == 'nginx_legacy.go':
            for alias in ['https://netix.dl.sourceforge.net/project/pcre/pcre/8.45/pcre-8.45.tar.gz', 'https://ftp.exim.org/pub/pcre/pcre-8.45.tar.gz']:
                add(alias, digest)
        if name == 'mysql_compat.go':
            add('https://ftp.gnu.org/gnu/ncurses/ncurses-6.5.tar.gz', digest)
    text = (ROOT / 'server/internal/executor/php_legacy.go').read_text()
    for source, digest in re.findall(r'"(https://[^"\s]+)",\s*"([a-f0-9]{64})"', text):
        add(source, digest)
    return [{'source': s, 'sha256': d} for s, d in sorted(found)]

def filehash(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()

def download(url, path, digest):
    for attempt in range(3):
        try:
            return download_once(url, path, digest)
        except urllib.error.HTTPError as error:
            if error.code != 429 and not 500 <= error.code < 600:
                raise
            if attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead):
            if attempt == 2:
                raise
        print('Download interrupted; resuming verified resource '+digest[:12], flush=True)
        time.sleep(2 * (attempt + 1))

def download_once(url, path, digest):
    https(url)
    path = Path(path)
    # A complete cached verification came from an anonymous HTTPS download.
    # Recheck its bytes on resume; partial responses never satisfy this cache.
    if path.is_file() and filehash(path) == digest:
        return
    tmp = path.with_name(path.name + '.part')
    offset = tmp.stat().st_size if tmp.exists() else 0
    if offset and filehash(tmp) == digest:
        tmp.replace(path)
        return
    headers = {'User-Agent': 'OpsViewMirror/0.1.23'}
    if offset:
        headers['Range'] = 'bytes='+str(offset)+'-'
    try:
        req = urllib.request.Request(url, headers=headers)
        with OPENER.open(req, timeout=30) as res:
            append = offset and getattr(res, 'status', 200) == 206
            if append and not res.headers.get('Content-Range', '').startswith('bytes '+str(offset)+'-'):
                raise MirrorError('invalid download resume range')
            if not append:
                offset = 0
            expected_length = getattr(res, 'headers', {}).get('Content-Length')
            with tmp.open('ab' if append else 'wb') as out:
                size = offset
                while block := res.read(1 << 20):
                    size += len(block)
                    if size > MAX_BYTES:
                        raise MirrorError('archive exceeds 2 GiB')
                    out.write(block)
            if expected_length is not None and size - offset != int(expected_length):
                raise ConnectionError('download response interrupted')
        if filehash(tmp) != digest:
            raise MirrorError('download SHA-256 mismatch; stopped without fallback')
        tmp.replace(path)
    except MirrorError:
        tmp.unlink(missing_ok=True)
        raise
    # Keep incomplete network responses private for a digest-checked retry.

def token(name):
    value = os.environ.get(name, '')
    file = os.environ.get(name + '_FILE')
    if name == 'GITEE_TOKEN' and not file and (Path.home()/'.config/opsview/gitee-token').is_file():
        file = str(Path.home()/'.config/opsview/gitee-token')
    if not value and file:
        value = Path(file).read_text().strip()
    if name == 'GH_TOKEN' and not value:
        result = subprocess.run(['gh', 'auth', 'token'], capture_output=True, text=True)
        if result.returncode == 0:
            value = result.stdout.strip()
    if not value:
        raise MirrorError(name + ' is required (environment or '+name+'_FILE)')
    return value

class Provider:
    def __init__(self, kind, repo=None):
        self.kind = kind
        self.token = token('GITEE_TOKEN' if kind == 'gitee' else 'GH_TOKEN')
        self.repo = repo or (GE_REPO if kind == 'gitee' else GH_REPO)
        self.api = ('https://gitee.com/api/v5' if kind == 'gitee' else 'https://api.github.com')
        self.base = self.api + '/repos/' + self.repo
        self.asset_cache = {}
        self.defer_verification = False

    def request(self, path, method='GET', data=None):
        attempts = 3 if method == 'GET' else 1
        for attempt in range(attempts):
            try:
                return self._request(path, method, data)
            except MirrorError as error:
                transient = 'connection failed' in str(error) or re.search(r'HTTP (429|5[0-9][0-9])', str(error))
                if not transient or attempt + 1 == attempts:
                    raise
                print(self.kind+' metadata request unavailable; retrying', flush=True)
                time.sleep(2 * (attempt + 1))

    def _request(self, path, method='GET', data=None):
        url = self.base + path if path.startswith('/') else path
        headers = {'User-Agent': 'OpsViewMirror/0.1.23', 'Accept': 'application/json'}
        if self.kind == 'gitee':
            # Gitee documents access_token as a query/form parameter. Never print URLs/errors containing it.
            if method == 'GET':
                url += ('&' if '?' in url else '?') + urllib.parse.urlencode({'access_token': self.token})
            else:
                data = dict(data or {}, access_token=self.token)
        else:
            headers['Authorization'] = 'Bearer ' + self.token
        body = None
        if data is not None:
            if self.kind == 'gitee':
                body = urllib.parse.urlencode({k: str(v).lower() if isinstance(v, bool) else v for k, v in data.items()}).encode()
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
            else:
                body = json.dumps(data).encode(); headers['Content-Type'] = 'application/json'
        try:
            with OPENER.open(urllib.request.Request(url, data=body, headers=headers, method=method), timeout=30) as res:
                return json.load(res) if res.status != 204 else None
        except urllib.error.HTTPError as e:
            if e.code == 404 and method == 'GET':
                return None
            raise MirrorError(self.kind + ' API HTTP ' + str(e.code)) from None
        except urllib.error.URLError:
            raise MirrorError(self.kind + ' API connection failed') from None

    def preflight(self):
        # GitHub Actions uses a repository installation token, which has no
        # user identity endpoint. Verify its repository access directly.
        if self.kind == 'gitee' and self.request(self.api + '/user') is None:
            raise MirrorError(self.kind + ' authentication failed')
        if self.request(self.base) is None:
            raise MirrorError(self.kind + ' repository unavailable')

    def release(self, tag, commit, body='', stage=True):
        existing = self.request('/releases/tags/' + urllib.parse.quote(tag, safe=''))
        if existing is not None:
            if existing.get('target_commitish') != commit:
                raise MirrorError(self.kind+' release targets a different commit; refusing to change it')
            return existing
        fields = dict(tag_name=tag, name='OpsView '+tag, body=body, target_commitish=commit, prerelease=stage or '-' in tag)
        if self.kind == 'github':
            fields['draft'] = False
        return self.request('/releases', 'POST', fields)

    def assets(self, release):
        if release['id'] in self.asset_cache:
            return self.asset_cache[release['id']]
        suffix = '/attach_files' if self.kind == 'gitee' else '/assets'
        items = []
        for page in range(1, 101):
            batch = self.request('/releases/'+str(release['id'])+suffix+'?per_page=100&page='+str(page))
            if not isinstance(batch, list):
                raise MirrorError(self.kind + ' invalid attachment response')
            items.extend(batch)
            if len(batch) < 100:
                self.asset_cache[release['id']] = items
                return items
        raise MirrorError('too many release attachments')

    def upload(self, release, path, name):
        headers = {'User-Agent': 'OpsViewMirror/0.1.23'}
        with tempfile.TemporaryFile() as body:
            if self.kind == 'gitee':
                boundary = 'opsview-' + os.urandom(16).hex()
                body.write(('--'+boundary+'\r\nContent-Disposition: form-data; name="access_token"\r\n\r\n'+self.token+'\r\n').encode())
                body.write(('--'+boundary+'\r\nContent-Disposition: form-data; name="file"; filename="'+name+'"\r\nContent-Type: application/octet-stream\r\n\r\n').encode())
                with open(path, 'rb') as f:
                    shutil.copyfileobj(f, body)
                body.write(('\r\n--'+boundary+'--\r\n').encode())
                headers['Content-Type'] = 'multipart/form-data; boundary='+boundary
                url = self.base+'/releases/'+str(release['id'])+'/attach_files'
            else:
                with open(path, 'rb') as f:
                    shutil.copyfileobj(f, body)
                headers.update({'Content-Type': 'application/octet-stream', 'Authorization': 'Bearer '+self.token})
                url = 'https://uploads.github.com/repos/'+self.repo+'/releases/'+str(release['id'])+'/assets?'+urllib.parse.urlencode({'name': name})
            headers['Content-Length'] = str(body.tell()); body.seek(0)
            if os.environ.get('OPSVIEW_MIRROR_CURL') == '1':
                return self.curl_upload(url,headers,body)
            try:
                with OPENER.open(urllib.request.Request(url, data=body, headers=headers, method='POST'), timeout=600) as res:
                    return json.load(res) if res.status != 204 else None
            except urllib.error.HTTPError as e:
                raise MirrorError(self.kind+' upload HTTP '+str(e.code)+' (check attachment size/quota/permissions)') from None

    def curl_upload(self,url,headers,body):
        # Credentials and multipart bytes travel through stdin/private FDs,
        # never argv, shell interpolation, environment dumps or error logs.
        settings=[('url',url),('request','POST'),('data-binary','@/dev/fd/'+str(body.fileno()))]
        settings += [('header',key+': '+value) for key,value in headers.items()]
        config='\n'.join(key+' = '+json.dumps(value) for key,value in settings)+'\n'
        result=subprocess.run(['curl','--config','-','--silent','--show-error','--proto','=https','--connect-timeout','15','--max-time','600','--write-out','\n%{http_code}'],input=config,capture_output=True,text=True,pass_fds=(body.fileno(),),timeout=630)
        if result.returncode:
            raise MirrorError(self.kind+' upload transport failed (curl '+str(result.returncode)+')')
        response,_,status=result.stdout.rpartition('\n')
        if not status.startswith('2'):
            raise MirrorError(self.kind+' upload HTTP '+status+' (check attachment size/quota/permissions)')
        return json.loads(response)

    def ensure_asset(self, release, path, name, digest, cache):
        if filehash(path) != digest:
            raise MirrorError('upload SHA-256 mismatch')
        matches = [a for a in self.assets(release) if a['name'] == name]
        if len(matches) > 1:
            raise MirrorError('duplicate release attachment: '+name)
        if matches and self.kind == 'github' and matches[0].get('state') == 'starter':
            # An interrupted HTTP upload is not a published, usable attachment.
            self.request('/releases/assets/'+str(matches[0]['id']), 'DELETE')
            self.asset_cache[release['id']].remove(matches[0])
            matches = []
        asset = matches[0] if matches else self.upload(release, path, name)
        if not matches:
            self.asset_cache[release['id']].append(asset)
        url = https(asset['browser_download_url'])
        if self.kind == 'gitee' and urllib.parse.urlsplit(url).hostname != 'gitee.com':
            raise MirrorError('unexpected Gitee attachment origin')
        if self.kind == 'gitee' and getattr(self,'defer_verification',False):
            return url # Only a pending manifest may contain these unverified URLs.
        # Public access and bytes are verified without any authentication headers.
        download(url, cache / ('verify-'+self.kind+'-'+hashlib.sha256(url.encode()).hexdigest()), digest)
        return url

class GiteeBuckets:
    """Reserve capacity before upload; keep product release headroom in the root repo."""
    def __init__(self, root, commit, cache):
        self.root, self.commit, self.cache = root, commit, cache
        self.lock = threading.Lock()
        self.owner = GE_REPO.split('/')[0]
        self.buckets = []
        self.next_number = 1
        self.add(root, ROOT_SOFTWARE_BYTES)
        for number in range(1, 33):
            repo = self.owner+'/dzh-ops-view-software-'+str(number).zfill(3)
            provider = Provider('gitee', repo)
            info = provider.request(provider.base)
            if info is None:
                self.next_number = number
                break
            if not info.get('public', False):
                raise MirrorError('Existing software mirror repository is not public: '+repo)
            self.add(provider, REPO_BYTES)
        else:
            raise MirrorError('Too many software mirror repositories')

    def add(self, provider, limit):
        provider.defer_verification = self.root.defer_verification
        release = provider.request('/releases/tags/'+MIRROR_TAG)
        if release is None:
            result = subprocess.run(['git','push','git@gitee.com:'+provider.repo+'.git',self.commit+':refs/heads/main'],capture_output=True,text=True)
            if result.returncode:
                raise MirrorError('Cannot initialize software mirror main; check Gitee SSH permissions: '+provider.repo)
            release = provider.release(MIRROR_TAG,self.commit,'OpsView fixed-digest software archives; product source and provenance: '+self.commit)
        usage = 0
        for page in range(1, 101):
            releases = provider.request('/releases?per_page=100&page='+str(page))
            if not isinstance(releases,list):
                raise MirrorError('Invalid Gitee release quota response')
            for item in releases:
                usage += sum(asset['size'] for asset in provider.assets(item))
            if len(releases)<100:
                break
        else:
            raise MirrorError('Cannot enumerate complete attachment usage')
        self.buckets.append({'provider':provider,'release':release,'used':usage,'limit':limit})

    def create(self):
        repo_name='dzh-ops-view-software-'+str(self.next_number).zfill(3)
        if self.next_number>32:
            raise MirrorError('Software mirror repository limit reached')
        fields={'name':repo_name,'path':repo_name,'description':'OpsView software archive mirror. Fixed SHA-256; large archives use verified 64 MiB parts.','public':1,'auto_init':False,'has_issues':False,'has_wiki':False}
        # Namespace may be an organization or the authenticated personal namespace.
        organization=self.root.request(self.root.api+'/orgs/'+self.owner)
        if organization is not None:
            info=self.root.request(self.root.api+'/orgs/'+self.owner+'/repos','POST',fields)
        else:
            fields['namespace']=self.owner
            info=self.root.request(self.root.api+'/user/repos','POST',fields)
        if not info.get('public',False):
            raise MirrorError('Gitee requires public visibility approval for '+repo_name+' before anonymous mirrors can be published')
        provider=Provider('gitee',self.owner+'/'+repo_name)
        self.add(provider,REPO_BYTES)
        self.next_number+=1
        print('Created software mirror repository: '+provider.repo,flush=True)

    def ensure(self,path,name,digest):
        size=Path(path).stat().st_size
        if size>SINGLE_BYTES:
            raise MirrorError('Attachment must be split before upload')
        with self.lock:
            bucket=None
            for item in self.buckets:
                if any(asset['name']==name for asset in item['provider'].assets(item['release'])):
                    bucket=item
                    break
            if bucket is None:
                bucket=next((item for item in self.buckets if item['used']+size<=item['limit']),None)
                if bucket is None:
                    self.create()
                    bucket=self.buckets[-1]
                bucket['used']+=size
        return bucket['provider'].ensure_asset(bucket['release'],path,name,digest,self.cache)

    def archive(self,path,digest):
        if Path(path).stat().st_size<=SINGLE_BYTES:
            return {'gitee':self.ensure(path,digest+'.archive',digest)}
        return {'giteeParts':archive_parts(path,digest,self.cache,self.ensure)}

def archive_parts(path,digest,cache,upload):
    directory=cache/('chunks-'+digest)
    directory.mkdir(exist_ok=True)
    parts=[]
    with open(path,'rb') as original:
        number=0
        while True:
            block=original.read(CHUNK_BYTES)
            if not block:
                break
            number+=1
            chunk=directory/str(number)
            chunk.write_bytes(block)
            part_digest=hashlib.sha256(block).hexdigest()
            url=upload(chunk,digest+'.part-'+str(number).zfill(3),part_digest)
            parts.append({'url':url,'sha256':part_digest,'size':len(block)})
    return parts


def coverage(index):
    by_key = {}
    for entry in index:
        https(entry['source'])
        if not re.fullmatch('[a-f0-9]{64}',entry['sha256']):
            raise MirrorError('invalid original archive digest')
        key = (entry['source'], entry['sha256'])
        if key in by_key:
            raise MirrorError('duplicate mirror index entry')
        for provider,host in [('gitee','gitee.com'),('github','github.com')]:
            parts=entry.get(provider+'Parts',[])
            if entry.get(provider):
                if parts or urllib.parse.urlsplit(https(entry[provider])).hostname!=host:
                    raise MirrorError('invalid '+provider+' mirror origin')
            else:
                if not parts or len(parts)>64 or sum(part['size'] for part in parts)>MAX_BYTES:
                    raise MirrorError('invalid '+provider+' fragment manifest')
                for part in parts:
                    if urllib.parse.urlsplit(https(part['url'])).hostname!=host or not re.fullmatch('[a-f0-9]{64}',part['sha256']) or not 0<part['size']<=100_000_000:
                        raise MirrorError('invalid '+provider+' fragment metadata')
        by_key[key] = entry
    missing = [e for e in inventory() if (e['source'], e['sha256']) not in by_key]
    if missing:
        raise MirrorError(str(len(missing))+' pinned downloads have no verified dual-source mirror; run sync before publishing')
    return len(by_key)

def fetch_original(digest,sources,cache):
    # A separate prefetch process may fill the same cache while uploads run.
    # Lock before touching resumable partials; the completed file is atomic.
    with (cache/(digest+'.lock')).open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        return fetch_original_locked(digest,sources,cache)

def fetch_original_locked(digest,sources,cache):
    path=cache/digest
    if path.exists() and filehash(path)==digest:
        return path
    for address in sources:
        try:
            download(address,path,digest)
            return path
        except (urllib.error.HTTPError,urllib.error.URLError,TimeoutError,ConnectionError,http.client.IncompleteRead):
            print('Pinned upstream unavailable; trying another declared URL for '+digest[:12],flush=True)
    raise MirrorError('All declared upstream URLs unavailable for '+digest)

def prefetch(args):
    cache=Path(args.cache);cache.mkdir(parents=True,exist_ok=True)
    grouped={}
    for entry in inventory():grouped.setdefault(entry['sha256'],[]).append(entry['source'])
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        tasks={pool.submit(fetch_original,digest,sources,cache):digest for digest,sources in grouped.items()}
        for i,future in enumerate(as_completed(tasks),1):
            future.result()
            print(str(i)+'/'+str(len(tasks))+' pinned upstream verified '+tasks[future][:12],flush=True)

def sync(args):
    ge, gh = Provider('gitee'), Provider('github')
    ge.defer_verification = args.defer_gitee_verification
    ge.preflight(); gh.preflight()
    cache = Path(args.cache); cache.mkdir(parents=True, exist_ok=True)
    releases = {p.kind:p.release(MIRROR_TAG, args.commit, 'Pinned OpsView software archives. SHA-256 checked before upload and after anonymous download.') for p in [ge, gh]}
    buckets=GiteeBuckets(ge,args.commit,cache)
    entries = inventory(); result = []
    grouped = {}
    for entry in entries:
        grouped.setdefault(entry['sha256'], []).append(entry['source'])
    # Prime read-only attachment snapshots before concurrent independent uploads.
    for provider in [ge, gh]:
        provider.assets(releases[provider.kind])
    abort = threading.Event()
    def mirror_archive(digest, sources):
        if abort.is_set():
            raise MirrorError("Mirror batch stopped after a verification failure")
        path = fetch_original(digest,sources,cache)
        urls = {}
        if abort.is_set():
            raise MirrorError('Mirror batch stopped after a verification failure')
        urls.update(buckets.archive(path,digest))
        if abort.is_set():
            raise MirrorError('Mirror batch stopped after a verification failure')
        originals=[u for u in sources if u.startswith('https://github.com/'+GH_REPO+'/releases/download/')]
        if originals:
            # The original published attachment was already anonymously fetched
            # and hashed above; no new GitHub upload needs a second transfer.
            if sources != originals:
                download(originals[0],cache/('verify-original-'+digest),digest)
            urls['github']=originals[0]
        elif Path(path).stat().st_size>SINGLE_BYTES:
            urls['githubParts']=archive_parts(path,digest,cache,lambda p,n,d:gh.ensure_asset(releases['github'],p,n,d,cache))
        else:
            urls['github']=gh.ensure_asset(releases['github'],path,digest+'.archive',digest,cache)
        return [dict(source=source, sha256=digest, **urls) for source in sources]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        tasks = {pool.submit(mirror_archive, digest, sources):digest for digest, sources in grouped.items()}
        try:
            for i, future in enumerate(as_completed(tasks), 1):
                result.extend(future.result())
                print(str(i)+'/'+str(len(grouped))+' verified '+tasks[future][:12], flush=True)
        except BaseException as error:
            abort.set()
            for future in tasks:
                future.cancel()
            print('Mirror batch stopped after '+type(error).__name__+'; incomplete mappings will not be published',flush=True)
            raise
    result.sort(key=lambda entry:(entry['source'],entry['sha256']))
    coverage(result)
    if ge.defer_verification:
        pending=cache.parent/'pending-mirrors.json'
        pending.write_text(json.dumps({'state':'pending-gitee-verification','commit':args.commit,'entries':result},ensure_ascii=False,indent=2)+'\n')
        print('Pending manifest saved; embedded mirror index unchanged:',len(result))
    else:
        save_index(result)

def save_index(entries):
    coverage(entries)
    tmp=INDEX.with_suffix('.tmp')
    tmp.write_text(json.dumps(entries,ensure_ascii=False,indent=2)+'\n')
    tmp.replace(INDEX)
    print('Verified mirror index saved:',len(entries))

def verify_gitee(args):
    pending=json.loads(Path(args.input).read_text())
    if pending.get('state')!='pending-gitee-verification' or not re.fullmatch('[a-f0-9]{40}',pending.get('commit','')):
        raise MirrorError('invalid pending mirror manifest')
    entries=pending['entries'];coverage(entries)
    cache=Path(args.cache);cache.mkdir(parents=True,exist_ok=True)
    by_digest={}
    for entry in entries:
        previous=by_digest.get(entry['sha256'])
        if previous and (previous.get('gitee'),previous.get('giteeParts'))!=(entry.get('gitee'),entry.get('giteeParts')):
            raise MirrorError('inconsistent Gitee mirror aliases')
        by_digest[entry['sha256']]=entry
    def verify(entry):
        parts=entry.get('giteeParts',[])
        if not parts:
            url=entry['gitee'];download(url,cache/('verify-gitee-'+hashlib.sha256(url.encode()).hexdigest()),entry['sha256'])
            return
        whole=hashlib.sha256()
        for part in parts:
            url=part['url'];path=cache/('verify-gitee-'+hashlib.sha256(url.encode()).hexdigest())
            download(url,path,part['sha256'])
            if path.stat().st_size!=part['size']:
                raise MirrorError('Gitee fragment size mismatch')
            with path.open('rb') as f:
                while block:=f.read(1<<20):whole.update(block)
        if whole.hexdigest()!=entry['sha256']:
            raise MirrorError('Gitee reconstructed archive SHA-256 mismatch')
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        tasks={pool.submit(verify,entry):digest for digest,entry in by_digest.items()}
        for i,future in enumerate(as_completed(tasks),1):
            future.result()
            print(str(i)+'/'+str(len(tasks))+' Gitee anonymously verified '+tasks[future][:12],flush=True)
    save_index(entries)

def publish(args):
    coverage(json.loads(INDEX.read_text()))
    provider = Provider('gitee'); provider.preflight()
    dist = ROOT / 'dist'; sums = {}
    for line in (dist / 'SHA256SUMS').read_text().splitlines():
        digest, name = line.split()
        if not re.fullmatch('[a-f0-9]{64}', digest) or Path(name).name != name:
            raise MirrorError('invalid checksum manifest')
        if name in sums:
            raise MirrorError('duplicate checksum manifest entry')
        sums[name] = digest
    names = ['install.sh', 'opsview-linux-amd64.tar.gz', 'SHA256SUMS']
    for name in names[:2]:
        if sums.get(name) != filehash(dist / name):
            raise MirrorError('release checksum mismatch')
    release = provider.release(args.tag, args.commit, (ROOT / 'docs/releases' / (args.tag+'.md')).read_text(), stage=True)
    used = 0
    for page in range(1, 101):
        releases = provider.request('/releases?per_page=100&page='+str(page))
        if not isinstance(releases, list):
            raise MirrorError('Cannot verify product attachment capacity')
        used += sum(a['size'] for r in releases for a in provider.assets(r))
        if len(releases) < 100:
            break
    else:
        raise MirrorError('Cannot enumerate complete product attachment usage')
    existing_names = {a['name'] for a in provider.assets(release)}
    pending = sum((dist / name).stat().st_size for name in names if name not in existing_names)
    if any((dist / name).stat().st_size > 100_000_000 for name in names) or used + pending > 1_000_000_000:
        raise MirrorError('Insufficient Gitee product attachment capacity; no assets published')
    if not release.get('prerelease', False):
        # Existing public releases may be verified, but missing/different assets are never changed.
        if sorted(a['name'] for a in provider.assets(release)) != sorted(names):
            raise MirrorError('published Gitee release is immutable')
    with tempfile.TemporaryDirectory() as d:
        for name in names:
            provider.ensure_asset(release, dist / name, name, filehash(dist / name), Path(d))
    if args.finalize:
        provider.request('/releases/'+str(release['id']), 'PATCH', {'prerelease': '-' in args.tag})
    print('Gitee release anonymously verified'+(' and finalized' if args.finalize else ' (staged)'))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('inventory'); sub.add_parser('check')
    p = sub.add_parser('sync'); p.add_argument('--commit', required=True); p.add_argument('--cache', default=str(ROOT / 'dist/mirror-cache')); p.add_argument('--jobs', type=int, choices=range(1,5), default=4)
    p.add_argument('--defer-gitee-verification',action='store_true',help='Write a pending manifest only; verify-gitee must complete before publishing')
    p = sub.add_parser('verify-gitee'); p.add_argument('--input',required=True); p.add_argument('--cache',default=str(ROOT/'dist/mirror-cache')); p.add_argument('--jobs',type=int,choices=range(1,5),default=4)
    p = sub.add_parser('prefetch'); p.add_argument('--cache',default=str(ROOT/'dist/mirror-cache')); p.add_argument('--jobs',type=int,choices=range(1,5),default=4)
    p = sub.add_parser('publish'); p.add_argument('--tag', required=True); p.add_argument('--commit', required=True); p.add_argument('--finalize', action='store_true')
    args = parser.parse_args()
    try:
        if args.command in ('sync','publish') and not re.fullmatch('[a-f0-9]{40}',args.commit):
            raise MirrorError('An exact approved main commit SHA is required')
        if args.command == 'inventory':
            print(json.dumps(inventory(), indent=2))
        elif args.command == 'check':
            print('Verified dual-source coverage:',coverage(json.loads(INDEX.read_text())))
        elif args.command == 'sync':
            sync(args)
        elif args.command == 'verify-gitee':
            verify_gitee(args)
        elif args.command == 'prefetch':
            prefetch(args)
        else:
            if not re.fullmatch(r'v\d+\.\d+\.\d+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?', args.tag):
                raise MirrorError('invalid release tag')
            publish(args)
    except (MirrorError, OSError, ValueError, KeyError) as e:
        # Network errors may contain a token-bearing URL; never print their repr.
        if isinstance(e, urllib.error.URLError):
            print('Mirror operation failed: network error', file=__import__('sys').stderr)
        else:
            print('Mirror operation failed: '+str(e), file=__import__('sys').stderr)
        raise SystemExit(1)

if __name__ == '__main__':
    main()
