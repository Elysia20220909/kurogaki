#!/usr/bin/env python3
"""Control only the optional, localhost-bound purple-team practice project."""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from bootstrap_splunk import LabError

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / '.local-runtime/purple-lab'
EVIDENCE = ROOT / 'evidence-local/purple-lab'
COMPOSE = ROOT / 'deploy' / 'compose' / 'purple-lab.yml'
TARGET = 'http://purple-lab-target:8080'


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    path.chmod(0o600)


def initialize(accept=False):
    os.umask(0o077)
    STATE.mkdir(parents=True, exist_ok=True)
    STATE.chmod(0o700)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    EVIDENCE.chmod(0o700)
    logs = EVIDENCE / 'logs'
    logs.mkdir(exist_ok=True)
    # The unprivileged official WAF must append its audit file here. The host
    # parent remains private; no credentials are stored in this directory.
    logs.chmod(0o777)
    for name in ('splunk-admin-password', 'splunk-search-password', 'hec-token'):
        path = STATE / name
        if not path.exists():
            value = str(uuid.uuid4()) if name == 'hec-token' else secrets.token_hex(32)
            path.write_text(value + '\n')
        if not path.read_text().strip():
            raise RuntimeError('既存の演習秘密ファイルが空です。自動では置き換えません。')
        path.chmod(0o600)
    if accept:
        save_json(STATE / 'terms-acceptance.json', {
            'accepted_at': datetime.now(timezone.utc).isoformat(),
            'terms': 'https://www.splunk.com/en_us/legal/splunk-general-terms.html',
            'scope': 'local liminwall-purple-lab Splunk instance',
        })
    modefile = STATE / 'waf-mode'
    if not modefile.exists():
        modefile.write_text('DetectionOnly\n')
    mode = modefile.read_text().strip()
    if mode not in ('DetectionOnly', 'On'):
        raise RuntimeError('演習 WAF のモードファイルを確認してください。')
    accepted = (STATE / 'terms-acceptance.json').exists()
    entries = {
        'LAB_SPLUNK_PASSWORD': (STATE / 'splunk-admin-password').read_text().strip(),
        'LAB_WAF_MODE': mode,
        'LAB_SPLUNK_START_ARGS': '--accept-license' if accepted else '--no-prompt',
        'LAB_SPLUNK_GENERAL_TERMS': '--accept-sgt-current-at-splunk-com' if accepted else 'not-accepted',
    }
    envfile = STATE / 'compose.env'
    envfile.write_text(''.join(f'{k}={v}\n' for k, v in entries.items()))
    envfile.chmod(0o600)


def compose(*args, capture=False):
    cmd = ['docker', 'compose', '--project-name', 'liminwall-purple-lab', '--env-file',
           str(STATE / 'compose.env'), '-f', str(COMPOSE), *args]
    return subprocess.run(cmd, cwd=ROOT, check=True, text=True,
                          capture_output=capture)


def bootstrap(*args):
    subprocess.run([sys.executable, str(ROOT / 'lab/purple/bootstrap_splunk.py'),
                    '--state-dir', str(STATE), '--url', 'https://127.0.0.1:18089',
                    '--hec-url', 'https://127.0.0.1:18088', *args], check=True)


def start(accept=False):
    initialize(accept)
    if not (STATE / 'terms-acceptance.json').exists():
        raise RuntimeError('Splunk の利用規約を確認したあと、start --accept-splunk-terms で実行してください。init は利用規約に同意しません。')
    compose('up', '-d', 'juice-shop', 'waf', 'splunk')
    # Docker creates the parent of the read-only metadata file as root. Only
    # this volume directory must be writable for Splunk's REST-created ACLs;
    # the shipped default.meta and app configuration remain read-only.
    compose('exec', '-T', '--user', '0', 'splunk', 'chown',
            'splunk:splunk', '/opt/splunk/etc/apps/liminwall_lab/metadata')
    print('Splunk の初期化を待っています。Apple Silicon では初回の実行に時間がかかることがあります。', flush=True)
    bootstrap('configure', '--trust-local-new-instance')
    compose('up', '-d', 'collector')
    print('演習対象 http://localhost:18790 / Splunk http://localhost:18000')
    print('次: ./scripts/lab/purple-lab.sh connect を実行し、新しい WAF 対象で Liminwall 診断')


def status():
    compose('ps')
    print('WAF:', (STATE / 'waf-mode').read_text().strip())
    path = EVIDENCE / 'logs/collector-status.json'
    if path.exists():
        data = json.loads(path.read_text())
        print('コレクタ:', json.dumps({k: data.get(k) for k in
              ('updated_at', 'healthy', 'hec_healthy', 'pending_count')}, ensure_ascii=False))
    print('アカウント情報は .local-runtime/purple-lab/ の非公開ファイルにだけ保管します。')


def mode(value):
    initialize()
    selected = {'detection': 'DetectionOnly', 'blocking': 'On'}[value]
    (STATE / 'waf-mode').write_text(selected + '\n')
    initialize()
    compose('up', '-d', '--no-deps', '--force-recreate', 'waf')
    wait_for_waf()
    print('WAF モード:', selected, '（切り替え前後の収集区間を 1 つにまとめないでください。）')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def wait_for_waf():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            request = urllib.request.Request('http://127.0.0.1:18790/healthz',
                headers={'Host': 'purple-lab-target:8080'})
            with opener.open(request, timeout=5) as response:
                if response.status == 200:
                    return
        except (OSError, urllib.error.URLError, http.client.HTTPException):
            pass
        time.sleep(1)
    raise RuntimeError('モード変更後、WAF の準備ができていません。演習の状態を確認してください。')


def liminwall_request(path, data=None):
    key = (ROOT / '.local-runtime/jwt.key').read_bytes().strip()
    enc = lambda b: base64.urlsafe_b64encode(b).decode().rstrip('=')
    now = int(time.time())
    message = enc(b'{"alg":"HS256","typ":"JWT"}') + '.' + enc(json.dumps(
        {'sub': 'Liminwall', 'iat': now, 'exp': now + 120}).encode())
    token = message + '.' + enc(hmac.new(key, message.encode(), hashlib.sha256).digest())
    req = urllib.request.Request('http://127.0.0.1:8787' + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=30) as response:
        return json.load(response)


def connect():
    from bootstrap_splunk import Client
    pin = (STATE / 'splunk-management.sha256').read_text().strip()
    password = (STATE / 'splunk-search-password').read_text().strip()
    client = Client('https://127.0.0.1:18089', pin, 'liminwall_lab_search', password)
    client.request('GET', '/services/server/info')
    inspect = subprocess.run(['docker', 'inspect', '--format',
       '{{json .NetworkSettings.Networks}}', 'liminwall-local-liminwall-1'],
       check=True, capture_output=True, text=True)
    if 'liminwall-purple-lab-front' not in json.loads(inspect.stdout):
        subprocess.run(['docker', 'network', 'connect', 'liminwall-purple-lab-front',
                        'liminwall-local-liminwall-1'], check=True)
    sources = liminwall_request('/api/purple/sources').get('sources', [])
    matching = [s for s in sources if s.get('name') == 'ローカル Purple 演習用 Splunk']
    expected = {'base_url': 'https://purple-lab-splunk:8089',
                'index': 'liminwall_lab', 'audit_sourcetype': 'liminwall:lab:audit',
                'alert_sourcetype': 'liminwall:lab:alert',
                'correlation_field': 'liminwall_verification_id', 'action_field': 'action',
                'tls_fingerprint': pin}
    if not matching:
        source = liminwall_request('/api/purple/sources', {
            'name': 'ローカル Purple 演習用 Splunk', 'enabled': True,
            'config': expected,
            'username': 'liminwall_lab_search', 'password': password})
        source_id = source['id']
    else:
        if len(matching) != 1 or matching[0].get('config') != expected or not matching[0].get('enabled') or not matching[0].get('credential_set'):
            raise RuntimeError('同名の既存演習接続が現在の設定と異なります。接続管理で確認してください。')
        source_id = matching[0]['id']
    if liminwall_request(f'/api/purple/sources/{source_id}/test', {}).get('ok') is not True:
        raise RuntimeError('Liminwall で演習用 Splunk の接続確認に失敗しました。')
    asset = liminwall_request('/api/assets', {'assets': [{'type': 'service',
        'url': TARGET, 'page_title': 'Purple lab: Juice Shop via WAF'}]})
    rows = asset.get('results', [])
    if asset.get('errors') or len(rows) != 1 or rows[0].get('type') != 'service' or not str(rows[0].get('id', '')).isdigit() or int(rows[0]['id']) <= 0:
        raise RuntimeError('演習 WAF 資産の登録に失敗しました。Liminwall の資産一覧を確認してください。')
    save_json(STATE / 'liminwall-connection.json', {'source_id': source_id, 'target': TARGET,
               'asset_result': asset})
    print('Liminwall に新しい演習用 Splunk 接続と WAF 資産を登録しました。source_id=', source_id)
    print('新しい作業の点検対象:', TARGET, '（既存の脆弱性の対象は変更しません。）')


def export_logs(verification_id, start, end):
    # Export real Splunk results, including alert events created by its rule.
    from bootstrap_splunk import Client
    identifier = str(uuid.UUID(verification_id))
    first = datetime.fromisoformat(start.replace('Z', '+00:00'))
    last = datetime.fromisoformat(end.replace('Z', '+00:00'))
    if first.tzinfo is None or last.tzinfo is None or not first < last:
        raise RuntimeError('開始時刻と終了時刻は、タイムゾーン付きの ISO 8601 形式でなければなりません。')
    if (last - first).total_seconds() > 86400 or last.timestamp() > time.time():
        raise RuntimeError('防御検証のエクスポートは、過去 24 時間以内の区間に分けてください。')
    client = Client('https://127.0.0.1:18089',
        (STATE / 'splunk-management.sha256').read_text().strip(), 'liminwall_lab_search',
        (STATE / 'splunk-search-password').read_text().strip())
    folder = EVIDENCE / ('export-' + identifier + '-' + str(int(time.time())))
    folder.mkdir(parents=True)
    metadata = {'verification_id': identifier, 'start': start, 'end': end,
                'exported_at': datetime.now(timezone.utc).isoformat(),
                'completeness_confirmed': False, 'files': {}}
    for kind in ('audit', 'alert'):
        search = f'search index=liminwall_lab sourcetype="liminwall:lab:{kind}" | fields _raw _time | spath | where liminwall_verification_id="{identifier}" | head 10001'
        rows, warnings = client.export(search, first.timestamp(), last.timestamp())
        if warnings or len(rows) > 10000:
            raise RuntimeError('Splunk のエクスポートに警告、またはイベント上限の超過があります。')
        if any(not isinstance(row.get('_raw'), str) for row in rows):
            raise RuntimeError('Splunk 検索結果に原文がありません。')
        raw = ''.join(row['_raw'] + '\n' for row in rows)
        file = folder / (kind + '.jsonl')
        file.write_text(raw)
        file.chmod(0o600)
        metadata['files'][kind] = {'count': len(rows),
             'sha256': hashlib.sha256(raw.encode()).hexdigest()}
    save_json(folder / 'manifest.json', metadata)
    print('実際の監査・Splunk アラートファイル:', folder)
    print('原本の収集、期間、コレクタの状態を確認したあと、エクスポート全体の確認を選択してください。')


def main():
    parser = argparse.ArgumentParser(description='別個の Juice Shop・WAF・Splunk 演習環境')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('init')
    commands.add_parser('start').add_argument('--accept-splunk-terms', action='store_true')
    commands.add_parser('status')
    commands.add_parser('stop')
    commands.add_parser('connect')
    commands.add_parser('check').add_argument('--waf-only', action='store_true')
    commands.add_parser('mode').add_argument('value', choices=['detection', 'blocking'])
    commands.add_parser('alerts').add_argument('value', choices=['on', 'off'])
    commands.add_parser('loop-rule', help='隔離されたローカル演習用 Splunk への構造化ルールの適用').add_argument('arguments', nargs=argparse.REMAINDER)
    p = commands.add_parser('export')
    p.add_argument('--uuid', required=True)
    p.add_argument('--start', required=True)
    p.add_argument('--end', required=True)
    args = parser.parse_args()
    try:
        if args.command == 'init':
            initialize()
            print('ローカル演習の秘密情報とフォルダの準備が完了しました。まだコンテナは実行していません。')
        elif args.command == 'start': start(args.accept_splunk_terms)
        elif args.command == 'stop': compose('stop')
        elif args.command == 'status': status()
        elif args.command == 'mode': mode(args.value)
        elif args.command == 'alerts': bootstrap('detection', args.value)
        elif args.command == 'loop-rule':
            subprocess.run([sys.executable, str(ROOT / 'lab/purple/loop_rule.py'), *args.arguments], check=True)
        elif args.command == 'connect': connect()
        elif args.command == 'export': export_logs(args.uuid, args.start, args.end)
        elif args.command == 'check':
            subprocess.run([sys.executable, str(ROOT / 'lab/purple/check.py'),
                            *(['--waf-only'] if args.waf_only else [])], check=True)
    except (OSError, ValueError, RuntimeError, LabError, urllib.error.URLError, subprocess.SubprocessError) as exc:
        # Never print server bodies, subprocess output or credentials.
        if isinstance(exc, (RuntimeError, LabError)): print(str(exc), file=sys.stderr)
        else: print('演習の作業に失敗しました。実行状態、権限、接続を確認してください。', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
