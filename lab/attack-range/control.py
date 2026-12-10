#!/usr/bin/env python3
"""Install and inspect the optional official Attack Range management plane.

This controller never provisions a cloud lab or runs a simulation. Only the
explicit SSO commands authenticate through the user's interactive AWS flow;
the user's existing cloud credential directories are never read or mounted.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / '.local-runtime/attack-range'
SOURCE = STATE / 'upstream'
MANIFEST = ROOT / 'lab/attack-range/upstream.json'
COMPOSE = ROOT / 'deploy' / 'compose' / 'attack-range.yml'
PROJECT = 'aegis-attack-range'
MAX_RESPONSE = 2 * 1024 * 1024
READ_PATHS = ('/health', '/templates', '/configs', '/attack-range/list', '/openapi/openapi.json')


class RangeError(RuntimeError):
    pass


def manifest():
    value = json.loads(MANIFEST.read_text())
    sha = value.get('commit', '')
    if value.get('repository') != 'https://github.com/splunk/attack_range.git' or not re.fullmatch(r'[0-9a-f]{40}', sha):
        raise RangeError('公式リポジトリと固定コミットの情報を確認してください。')
    for service in ('api', 'app'):
        if value.get(service + '_image') != f'aegis-attack-range-{service}:{sha[:12]}':
            raise RangeError('イメージタグと固定コミットが一致しません。')
    if value.get('api_url') != 'http://127.0.0.1:4000' or value.get('app_url') != 'http://127.0.0.1:4321':
        raise RangeError('管理アドレスは、指定された localhost ポートだけを使えます。')
    return value


def private_dir(path):
    if path.is_symlink():
        raise RangeError('ランタイムフォルダにシンボリックリンクは使えません。')
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)


def private_json(path, value):
    if path.is_symlink():
        raise RangeError('ランタイム記録にシンボリックリンクは使えません。')
    private_dir(path.parent)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    path.chmod(0o600)


def run(*args, cwd=None, capture=False, timeout=None):
    # Keep stdout/stderr away from error messages: config/CLI failures can
    # include credential material. Build logs still stream to the operator.
    return subprocess.run(list(args), cwd=cwd or ROOT, check=True, text=True,
                          capture_output=capture, timeout=timeout)


def git(*args, capture=True, source=None):
    return run('git', '-C', str(source or SOURCE), *args, capture=capture, timeout=180)


def verify_source(value=None, source=None):
    value = value or manifest()
    source = source or SOURCE
    if source.is_symlink() or not (source / '.git').is_dir():
        raise RangeError('Attack Range のソースがありません。先に init を実行してください。')
    if git('rev-parse', 'HEAD', source=source).stdout.strip() != value['commit']:
        raise RangeError('既存の Attack Range ソースのコミットが異なります。自動では置き換えません。')
    if git('remote', 'get-url', 'origin', source=source).stdout.strip() != value['repository']:
        raise RangeError('既存の Attack Range ソースの origin が公式リポジトリと異なります。')
    if git('status', '--porcelain=v1', '--untracked-files=all', source=source).stdout.strip():
        raise RangeError('Attack Range ソースにローカル変更があります。上書きやビルドはしません。')
    for relative in ('api/Dockerfile', 'app/Dockerfile'):
        path = source / relative
        if not path.is_file() or path.is_symlink():
            raise RangeError('固定ソースの公式 Dockerfile がありません。')
    return value


def initialize():
    os.umask(0o077)
    value = manifest()
    private_dir(STATE)
    if not SOURCE.exists():
        # Publish a new source directory only after a complete verified
        # checkout. A failed fetch must not leave a partial SOURCE that blocks
        # retries, and cleanup must never remove an existing user's checkout.
        temporary_source = Path(tempfile.mkdtemp(prefix='.upstream-install-', dir=STATE))
        try:
            run('git', 'init', '--quiet', str(temporary_source), capture=True)
            git('remote', 'add', 'origin', value['repository'], source=temporary_source)
            git('fetch', '--depth=1', 'origin', value['commit'], source=temporary_source)
            git('checkout', '--detach', value['commit'], source=temporary_source)
            verify_source(value, source=temporary_source)
            if SOURCE.exists() or SOURCE.is_symlink():
                raise RangeError('インストール中に既存のソースパスが現れました。自動では置き換えません。')
            temporary_source.rename(SOURCE)
        finally:
            if temporary_source.exists():
                shutil.rmtree(temporary_source)
    verify_source(value)
    # These are isolated state directories, never $HOME/.aws or ~/.azure.
    # Existing keys/configs are preserved; initialization creates no keys.
    for name in ('config', 'ssh_keys', 'wireguard_config', 'logs',
                 'cloud-disabled', 'cloud-disabled/aws',
                 'cloud-disabled/azure', 'cloud-disabled/gcloud'):
        private_dir(STATE / name)
    print('Attack Range の公式固定ソースと非公開ランタイムフォルダの準備が完了しました。')


def compose(*args, capture=False):
    return run('docker', 'compose', '--project-name', PROJECT, '-f', str(COMPOSE),
               *args, capture=capture)


def build():
    initialize()
    # The existing Splunk practice stack also uses substantial memory. Avoid
    # Compose building Python/cloud CLIs and the Node frontend concurrently.
    compose('build', 'api')
    compose('build', 'app')
    value = manifest()
    images = {}
    for service in ('api', 'app'):
        tag = value[service + '_image']
        image = run('docker', 'image', 'inspect', '--format', '{{.Id}}', tag, capture=True).stdout.strip()
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
            raise RangeError('ビルドイメージ ID を確認できません。')
        images[service] = {'tag': tag, 'image_id': image}
    private_json(STATE / 'installation.json', {
        'recorded_at': datetime.now(timezone.utc).isoformat(),
        'repository': value['repository'], 'commit': value['commit'],
        'compose_sha256': hashlib.sha256(COMPOSE.read_bytes()).hexdigest(),
        'images': images, 'cloud_credentials_connected': False,
        'cloud_lab_provisioned': False,
    })


def start():
    initialize()
    compose('up', '-d', '--no-build', '--wait', '--wait-timeout', '180', 'api', 'app')
    print('Attack Range UI: http://localhost:4321 / API: http://localhost:4000')
    print('管理サービスを準備しました。クラウドの演習サーバーはまだ構築していません。')


def sso(action):
    """Authenticate only through the user's interactive IAM Identity Center flow.

    The temporary CLI container does not join the management network or pass
    credentials to its API. AWS account/role selection stays in the wizard.
    """
    os.umask(0o077)
    if action not in ('configure', 'login'):
        raise RangeError('サポートしている AWS SSO 操作ではありません。')
    private_dir(STATE)
    auth_dir = STATE / 'aws-sso'
    private_dir(auth_dir)
    if action == 'login':
        config = auth_dir / 'config'
        if config.is_symlink() or not config.is_file():
            raise RangeError('SSO プロファイルがありません。sso-configure で aegisloop プロファイルを先に設定してください。')
    cli_args = (['configure', 'sso'] if action == 'configure'
                else ['sso', 'login', '--profile', 'aegisloop'])
    print('ブラウザで AWS SSO ログインと、アカウントおよびロールの選択を直接完了してください。', flush=True)
    if action == 'configure':
        print('CLI profile name の入力には aegisloop を使ってください。', flush=True)
    run('docker', 'run', '--rm', '-it', '--memory', '512m', '--cpus', '1',
        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
        '--env', 'AWS_EC2_METADATA_DISABLED=true',
        '--mount', f'type=bind,source={auth_dir},target=/root/.aws',
        '--entrypoint', 'aws', manifest()['api_image'],
        *cli_args, '--use-device-code', '--no-browser')
    print('AWS SSO ログインの段階が終了しました。クラウドサーバーの作成や API 資格情報の接続は行っていません。')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get(path, *, ui=False, expect_json=True):
    if (ui and path != '/') or (not ui and path not in READ_PATHS):
        raise RangeError('doctor は指定された照会パスだけを使えます。')
    value = manifest()
    base = value['app_url' if ui else 'api_url']
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(base + path, method='GET')
    with opener.open(req, timeout=30) as response:
        if response.status != 200:
            raise RangeError('管理照会が正常に応答しませんでした。')
        body = response.read(MAX_RESPONSE + 1)
    if len(body) > MAX_RESPONSE:
        raise RangeError('管理照会の応答が上限を超えました。')
    if expect_json:
        decoded = json.loads(body)
        if not isinstance(decoded, dict):
            raise RangeError('管理照会の JSON 形式が正しくありません。')
        return decoded
    return len(body)


def list_count(value, field):
    items = value.get(field)
    if not isinstance(items, list):
        raise RangeError('管理照会の一覧形式が正しくありません。')
    return len(items)


def openapi_route_count(value):
    version = value.get('openapi')
    paths = value.get('paths')
    if not isinstance(version, str) or not re.fullmatch(r'3\.\d+\.\d+', version) or not isinstance(paths, dict):
        raise RangeError('管理 API の OpenAPI ドキュメント形式が正しくありません。')
    return len(paths)


def doctor():
    value = verify_source()
    health = get('/health')
    if health.get('status') != 'healthy':
        raise RangeError('Attack Range API の health が healthy ではありません。')
    templates = get('/templates')
    configs = get('/configs')
    ranges = get('/attack-range/list')
    spec = get('/openapi/openapi.json')
    report = {
        'checked_at': datetime.now(timezone.utc).isoformat(),
        'upstream_commit': value['commit'],
        'management_healthy': True,
        'api_reported_version': str(health.get('version', 'unknown'))[:80],
        'template_count': list_count(templates, 'templates'),
        'saved_config_count': list_count(configs, 'configs'),
        'listed_range_count': list_count(ranges, 'attack_ranges'),
        'openapi_route_count': openapi_route_count(spec),
        'ui_bytes': get('/', ui=True, expect_json=False),
        'provider_flags_are_authentication_proof': False,
        'cloud_credentials_connected': False,
        'cloud_lab_provisioned_by_this_check': False,
        'simulation_executed_by_this_check': False,
        'checked_paths': list(READ_PATHS) + ['UI /'],
    }
    private_json(STATE / 'doctor.json', report)
    print('管理 API、テンプレート、設定一覧、演習一覧、OpenAPI ドキュメント、ウェブ UI の照会を確認しました。')
    print('テンプレート:', report['template_count'], '/ 保存済み設定:', report['saved_config_count'],
          '/ 演習一覧:', report['listed_range_count'])
    print('available の表示は、クラウド認証やサーバー構築の証明ではありません。')
    return report


def main():
    parser = argparse.ArgumentParser(description='任意の公式 Attack Range ローカル管理サービス')
    parser.add_argument('command', choices=['init', 'build', 'start', 'status', 'stop', 'doctor', 'install', 'sso-configure', 'sso-login'])
    args = parser.parse_args()
    try:
        if args.command == 'init': initialize()
        elif args.command == 'build': build()
        elif args.command == 'start': start()
        elif args.command == 'status': compose('ps')
        elif args.command == 'stop': compose('stop')
        elif args.command == 'doctor': doctor()
        elif args.command == 'sso-configure': sso('configure')
        elif args.command == 'sso-login': sso('login')
        else:
            build()
            start()
            doctor()
    except (OSError, ValueError, RangeError, urllib.error.URLError, subprocess.SubprocessError) as exc:
        if isinstance(exc, RangeError):
            print(str(exc), file=sys.stderr)
        else:
            print('Attack Range の操作に失敗しました。Docker、ネットワーク、固定ソースの状態を確認してください。', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
