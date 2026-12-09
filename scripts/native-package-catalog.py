#!/usr/bin/env python3
"""Promote only fully verified, published-package candidates; never invent checksums."""
import argparse,hashlib,json,os,pathlib
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--caddy-only', action='store_true', help='promote the dedicated Caddy acceptance matrix')
args=parser.parse_args()
root=pathlib.Path(__file__).resolve().parents[1]
entries=json.loads((root/'packages/catalog/versions.json').read_text())
reports=[json.loads(p.read_text()) for p in (root/'dist/packages').glob('*.tar.gz.json')]
targets=json.loads((root/'packages/catalog/native-targets.json').read_text())
systems={'ubuntu:22.04','ubuntu:24.04','debian:12','debian:13'}
target_ids=targets['entries']
if args.caddy_only:
    target_ids=[entry['id'] for entry in entries if entry['software']=='caddy' and entry['id'] in target_ids]
    assert target_ids, 'no Caddy targets declared'
expected={(entry,system) for entry in target_ids for system in systems}
assert len(reports)==len(expected), f'expected {len(expected)} acceptance reports, received {len(reports)}'
tag=os.environ['SOFTWARE_TAG'];repo=os.environ['GITHUB_REPOSITORY']
seen=set()
for report in reports:
    key=(report['catalogId'],report['system'])
    assert key in expected and key not in seen;seen.add(key)
    assert report['binaryVerified'] and report['protocolVerified'] and report['runtimeVerified']
    assert report['systemdVerified']
    entry=next(e for e in entries if e['id']==report['catalogId'])
    assert report['version']==entry['version'] and report['recipeRevision']==entry['recipeRevision']
    if entry['software']=='caddy':
        assert report.get('architecture') == 'amd64', f'Caddy was not verified on amd64 for {key}'
        assert report['official'] is False and report.get('liveVersionSwitchVerified') is True, f'Caddy build or switch was not verified for {key}'
    if not report['official']:
        artifact=root/'dist/packages'/(report['catalogId']+'-'+report['system'].replace(':','-')+'.tar.gz')
        assert artifact.is_file() and hashlib.sha256(artifact.read_bytes()).hexdigest()==report['sha256']
    else:
        assert report['sha256']==entry['sha256'] and report['source']==entry['source']
    systems=entry.setdefault('verifiedSystems',{}).setdefault('binary',[])
    if report['system'] not in systems: systems.append(report['system'])
    if not report['official']:
        name=report['catalogId']+'-'+report['system'].replace(':','-')+'.tar.gz'
        entry['binaries']=[a for a in entry.get('binaries',[]) if a['system'] != report['system']]
        entry['binaries'].append({'system':report['system'],'source':f'https://github.com/{repo}/releases/download/{tag}/{name}','sha256':report['sha256'],'buildPrefix':report['buildPrefix'],'runtimePackages':report['runtimePackages']})
        source=entry['verifiedSystems'].setdefault('source',[])
        if report['system'] not in source: source.append(report['system'])
        entry['methods']=['binary','source']
    else: entry['methods']=['binary']
    entry.pop('disabledReason',None)
    if entry['software']=='caddy' and set(entry['verifiedSystems']['binary'])=={'ubuntu:22.04','ubuntu:24.04','debian:12','debian:13'}:
        entry['description']='固定源码、依赖与 Go 工具链。极速安装及编译安装已通过四种系统验收。'
assert seen==expected
(root/'dist/verified-catalog.json').write_text(json.dumps(entries,ensure_ascii=False,indent=2)+'\n')
(root/'dist/native-acceptance.json').write_text(json.dumps({'softwareTag':tag,'commit':os.environ['GITHUB_SHA'],'reports':reports},ensure_ascii=False,indent=2)+'\n')
