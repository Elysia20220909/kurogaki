#!/usr/bin/env python3
"""Prepare and inspect an AWS Windows range plan without provisioning resources.

There is deliberately no AWS login, key import, Terraform init/plan/apply,
remote backend, or destroy operation in this helper. The operator runs Terraform
separately after authentication, then supplies its private JSON plan for review.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / '.local-runtime/attack-range'
SOURCE = STATE / 'upstream'
MANIFEST = ROOT / 'lab/attack-range/upstream.json'
TEMPLATE = 'templates/aws/splunk_windows_aws.yml'
REGION = 'eu-central-1'
ALLOWED_REGIONS = ('eu-central-1', 'ap-northeast-2')
LIFECYCLE_MODES = ('automatic', 'manual')
WINDOWS_INSTANCE_TYPES = ('t3.large', 't3.medium')
TERRAFORM_VERSION = '1.14.4'
MAX_JSON = 32 * 1024 * 1024
VPC_CIDR = '10.0.0.0/16'
TAGS = ('AegisLoopProject', 'AegisLoopSession', 'AegisLoopExpiresAt')


class PlanError(RuntimeError):
    pass


def private_dir(path):
    if path.is_symlink():
        raise PlanError('非公開の作業フォルダにシンボリックリンクは使えません。')
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)


def private_write(path, content):
    if path.is_symlink():
        raise PlanError('非公開ファイルにシンボリックリンクは使えません。')
    private_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(content if isinstance(content, bytes) else content.encode('utf-8'))


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8')


def utc_text(value):
    return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def read_json(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_JSON:
        raise PlanError('JSON ファイルのパスとサイズを確認してください。')
    return json.loads(path.read_bytes())


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args, **kwargs):
    return subprocess.run(list(args), check=True, text=True,
                          capture_output=True, timeout=180, **kwargs)


def verify_source():
    value = read_json(MANIFEST)
    commit = value.get('commit', '')
    if value.get('repository') != 'https://github.com/splunk/attack_range.git' or not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise PlanError('公式リポジトリと固定コミットを確認してください。')
    if value.get('api_image') != 'aegis-attack-range-api:' + commit[:12]:
        raise PlanError('公式 API のイメージタグが固定コミットと異なります。')
    if SOURCE.is_symlink() or not (SOURCE / '.git').is_dir():
        raise PlanError('固定した公式ソースを先にインストールしてください。')
    git = lambda *args: run('git', '-C', str(SOURCE), *args).stdout.strip()
    if git('rev-parse', 'HEAD') != commit or git('remote', 'get-url', 'origin') != value['repository']:
        raise PlanError('公式ソースのコミットまたはリポジトリが異なります。')
    if git('status', '--porcelain=v1', '--untracked-files=all'):
        raise PlanError('公式ソースに変更があります。原本を自動では置き換えません。')
    return value


def load_template(image):
    """Parse the public pinned YAML using the already installed official image."""
    path = SOURCE / TEMPLATE
    if path.is_symlink() or not path.is_file():
        raise PlanError('固定の Windows テンプレートがありません。')
    script = 'import json,sys,yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'
    result = run('docker', 'run', '--rm', '-i', '--network', 'none', '--read-only',
                 '--memory', '512m', '--cpus', '1', '--cap-drop', 'ALL',
                 '--security-opt', 'no-new-privileges:true', '--entrypoint',
                 'python', image, '-c', script, input=path.read_text())
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise PlanError('公式テンプレートの形式が正しくありません。')
    return value


def whitelist(value):
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise PlanError('許可アドレスは、パブリック IPv4 1 つの /32 形式でなければなりません。') from exc
    address = network.network_address
    if (network.version != 4 or network.prefixlen != 32 or not address.is_global
            or address.is_multicast or address.is_reserved):
        raise PlanError('許可アドレスは、パブリック IPv4 1 つの /32 形式でなければなりません。')
    return str(network)


def exact_version(value):
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', value):
        raise PlanError('プロバイダとモジュールのバージョンは X.Y.Z の固定値でなければなりません。')
    return value


def checked_region(value):
    if value not in ALLOWED_REGIONS:
        raise PlanError('対応リージョンは Frankfurt(eu-central-1) またはソウル(ap-northeast-2)です。')
    return value


def checked_lifecycle(mode, hours):
    if mode not in LIFECYCLE_MODES or type(hours) is not int:
        raise PlanError('終了方式と計画期間を確認してください。')
    if (mode == 'automatic' and hours != 4) or (mode == 'manual' and not 1 <= hours <= 168):
        raise PlanError('自動終了の計画は 4 時間、手動終了の計画は最大 168 時間です。')
    return {
        'lifecycle_mode': mode, 'planned_session_hours': hours,
        'manual_cleanup_required': mode == 'manual',
        'automatic_cleanup_required': mode == 'automatic',
        'cleanup_responsibility': 'user' if mode == 'manual' else 'operator_verified_scheduler',
        'planned_end_semantics': 'manual_cleanup_target' if mode == 'manual' else 'verified_scheduler_target',
    }


def checked_windows_instance(value):
    if value not in WINDOWS_INSTANCE_TYPES:
        raise PlanError('Windows 対象のタイプは t3.large または t3.medium のみ許可します。')
    return value


def preparation_options(preparation):
    # Previously prepared four-hour plans remain readable. Manual plans must
    # explicitly identify the user's cleanup responsibility in their metadata.
    defaults = checked_lifecycle('automatic', 4)
    options = checked_lifecycle(preparation.get('lifecycle_mode', 'automatic'),
                                preparation.get('planned_session_hours', 4))
    for field in ('manual_cleanup_required', 'automatic_cleanup_required',
                  'cleanup_responsibility', 'planned_end_semantics'):
        value = preparation.get(field, defaults[field])
        check(type(value) is type(options[field]) and value == options[field],
              '準備資料の終了責任と計画期間の説明が一致しません。')
    return options, checked_windows_instance(preparation.get('windows_instance_type', 't3.large'))


def replace_passwords(value, password):
    """Replace all declared password fields and every repeated stock password."""
    count = 0
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if isinstance(key, str) and 'password' in key.lower() and isinstance(item, str):
                result[key] = password
                count += 1
            else:
                result[key], replaced = replace_passwords(item, password)
                count += replaced
        return result, count
    if isinstance(value, list):
        result = []
        for item in value:
            changed, replaced = replace_passwords(item, password)
            result.append(changed)
            count += replaced
        return result, count
    if value == 'changeme123!':
        return password, 1
    return value, 0


def checked_template(value, *, windows_instance_type='t3.large'):
    hosts = value.get('attack_range')
    if not isinstance(hosts, list) or len(hosts) != 2:
        raise PlanError('公式の Windows 単一対象の構成ではありません。')
    expected = {'splunk': ('t3.xlarge', True, False, 10),
                'win': (checked_windows_instance(windows_instance_type), False, True, 11)}
    for host in hosts:
        if not isinstance(host, dict) or host.get('name') not in expected:
            raise PlanError('許可していない対象サーバーです。')
        instance, linux, windows, octet = expected.pop(host['name'])
        if (host.get('instance_type') != instance or bool(host.get('linux')) != linux
                or bool(host.get('windows')) != windows or host.get('ip_last_octet') != octet
                or host.get('network', 'mgmt') != 'mgmt' or host.get('zeek') or host.get('zeek_monitor')):
            raise PlanError('公式の Windows 単一対象のサーバー条件が異なります。')
    if expected or value.get('general', {}).get('cloud_provider') != 'aws':
        raise PlanError('AWS の単一 Windows テンプレートを使ってください。')


def patch_once(text, pattern, replacement):
    changed, count = re.subn(pattern, replacement, text, count=0)
    if count != 1:
        raise PlanError('固定ソースの修正位置が想定と異なります。')
    return changed


def prepare(allowed_ip, aws_version, vpc_version, *, region=REGION, ttl_hours=4,
            lifecycle_mode='automatic', windows_instance_type='t3.large', now=None):
    os.umask(0o077)
    allowed_ip = whitelist(allowed_ip)
    region = checked_region(region)
    lifecycle = checked_lifecycle(lifecycle_mode, ttl_hours)
    windows_instance_type = checked_windows_instance(windows_instance_type)
    aws_version, vpc_version = exact_version(aws_version), exact_version(vpc_version)
    manifest = verify_source()
    template = load_template(manifest['api_image'])
    checked_template(template)
    for host in template['attack_range']:
        if host['name'] == 'win':
            host['instance_type'] = windows_instance_type
    password = 'Aa1!' + secrets.token_hex(20)  # Safe in both stock shell and PowerShell user_data.
    template, password_fields = replace_passwords(template, password)
    if password_fields < 6 or 'changeme123!' in json.dumps(template):
        raise PlanError('既定パスワードがすべて置き換えられていません。')
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires = now + timedelta(hours=ttl_hours)
    range_id = str(uuid.uuid4())
    template['general'].update({
        'attack_range_id': range_id, 'attack_range_name': 'aegisloop-windows',
        'key_name': range_id, 'ip_whitelist': allowed_ip,
        'status': 'prepared_not_provisioned',
    })
    template['aws']['region'] = region
    template['aws'].setdefault('aws_default_tags', {}).update({
        TAGS[0]: 'AegisLoop', TAGS[1]: range_id, TAGS[2]: utc_text(expires),
    })
    base = STATE / 'aws-plans'
    private_dir(base)
    base = base.resolve()
    final = base / range_id
    temporary = Path(tempfile.mkdtemp(prefix='.prepare-', dir=base))
    try:
        tfdir = temporary / 'terraform'
        private_dir(tfdir)
        tracked = run('git', '-C', str(SOURCE), 'ls-files', '-z', 'terraform/aws').stdout.split('\0')
        original = {}
        for relative in filter(None, tracked):
            rel = Path(relative)
            if rel.is_absolute() or '..' in rel.parts or rel.parts[:2] != ('terraform', 'aws'):
                raise PlanError('ソースパスが想定と異なります。')
            if rel.name in ('backend.tf', 'versions.tf'):
                raise PlanError('固定の上流ソースに、想定外の backend/versions ファイルがあります。')
            source = SOURCE / rel
            if source.is_symlink() or not source.is_file():
                raise PlanError('ソースファイルにシンボリックリンクは使えません。')
            destination = tfdir / rel.relative_to('terraform/aws')
            private_write(destination, source.read_bytes())
            original[str(destination.relative_to(tfdir))] = sha256(source)
        if not original:
            raise PlanError('Terraform ソースをコピーできませんでした。')
        network = tfdir / 'modules/network/resources.tf'
        text = patch_once(network.read_text(),
                          r'(source\s*=\s*"terraform-aws-modules/vpc/aws")',
                          r'\1\n  version = "' + vpc_version + '"\n'
                          '  manage_default_security_group = false')
        network.write_text(text)
        server = tfdir / 'modules/generic-server/resources.tf'
        text = patch_once(server.read_text(),
                          r'(  private_ip\s*=\s*var\.private_ip\n)',
                          r'\1  associate_public_ip_address = false\n')
        text = patch_once(text, r'(description = "Allow all inbound traffic"[\s\S]*?cidr_blocks = )\["0\.0\.0\.0/0"\]',
                          r'\1["' + VPC_CIDR + '"]')
        server.write_text(text)
        resources = tfdir / 'resources.tf'
        text = resources.read_text()
        for name in ('router', 'attack_range_servers'):
            text = patch_once(text, r'(module "' + name + r'" \{\n)',
                              r'\1  resource_tags = var.aws.aws_default_tags\n')
        resources.write_text(text)
        for module in ('router', 'generic-server'):
            module_dir = tfdir / 'modules' / module
            resources = module_dir / 'resources.tf'
            text = patch_once(resources.read_text(), r'(  private_ip\s*=\s*var\.private_ip\n)',
                              r'\1  volume_tags = var.resource_tags\n  disable_api_termination = false\n')
            resources.write_text(text)
            variable_path = module_dir / 'variables.tf'
            variable_path.write_text(variable_path.read_text() +
                                     '\nvariable "resource_tags" {\n  type = map(string)\n}\n')
        versions = ('terraform {\n  required_version = "= ' + TERRAFORM_VERSION + '"\n'
                    '  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n'
                    '      version = "= ' + aws_version + '"\n    }\n  }\n}\n')
        private_write(tfdir / 'versions.tf', versions)
        values = {key: template[key] for key in ('general', 'aws', 'attack_range')}
        private_write(temporary / 'terraform.tfvars.json', json_bytes(values))
        private_write(temporary / 'private-config.json', json_bytes(template))
        hashes = {str(path.relative_to(tfdir)): sha256(path) for path in tfdir.rglob('*') if path.is_file()}
        preparation = {
            'format_version': 1, 'prepared_at': utc_text(now), 'expires_at': utc_text(expires),
            'range_id': range_id, 'region': region, 'whitelist': allowed_ip,
            'upstream_commit': manifest['commit'], 'upstream_template': TEMPLATE,
            'terraform_version': TERRAFORM_VERSION, 'aws_provider_version': aws_version,
            'vpc_module_version': vpc_version, 'password_fields_replaced': password_fields,
            'root': str(final), 'terraform_dir': str(final / 'terraform'),
            'tfvars_path': str(final / 'terraform.tfvars.json'),
            'tfvars_sha256': sha256(temporary / 'terraform.tfvars.json'),
            'source_sha256': hashes, 'upstream_source_sha256': original,
            'source_changes': ['versions.tf', 'resources.tf', 'modules/network/resources.tf',
                               'modules/generic-server/resources.tf', 'modules/generic-server/variables.tf',
                               'modules/router/resources.tf', 'modules/router/variables.tf'],
            'local_backend': True, 'ssh_key_imported': False, 's3_backend_created': False,
            'cloud_resources_provisioned': False, 'ttl_scheduler_installed': False,
            'daily_budget_usd': 10, 'windows_instance_type': windows_instance_type,
            **lifecycle,
        }
        private_write(temporary / 'prepare.json', json_bytes(preparation))
        if final.exists():
            raise PlanError('既存の準備状態は置き換えません。')
        temporary.rename(final)
        return final / 'prepare.json'
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def verify_preparation(path, *, require_dependencies=True):
    preparation = read_json(path)
    region = checked_region(preparation.get('region'))
    _, windows_instance_type = preparation_options(preparation)
    root = path.parent.resolve()
    if preparation.get('root') != str(root) or preparation.get('terraform_dir') != str(root / 'terraform'):
        raise PlanError('準備資料のパスが一致しません。')
    verify_source()
    if preparation.get('upstream_commit') != read_json(MANIFEST).get('commit'):
        raise PlanError('準備資料の上流コミットが異なります。')
    tfdir = root / 'terraform'
    for relative, digest in preparation.get('source_sha256', {}).items():
        rel = Path(relative)
        if rel.is_absolute() or '..' in rel.parts:
            raise PlanError('準備ソースのパスが正しくありません。')
        item = tfdir / rel
        if item.is_symlink() or not item.is_file() or sha256(item) != digest:
            raise PlanError('準備のあと Terraform ソースが変更されています。')
    tfvars = root / 'terraform.tfvars.json'
    if tfvars.is_symlink() or sha256(tfvars) != preparation.get('tfvars_sha256'):
        raise PlanError('準備のあと Terraform 変数が変更されています。')
    variables = read_json(tfvars)
    if variables.get('aws', {}).get('region') != region:
        raise PlanError('準備資料と Terraform 変数の AWS リージョンが異なります。')
    checked_template(variables, windows_instance_type=windows_instance_type)
    for item in tfdir.glob('*.tf'):
        if re.search(r'backend\s+"', item.read_text()):
            raise PlanError('事前 plan にリモート backend は使えません。')
    allowed = set(preparation.get('source_sha256', {}))
    actual = {str(item.relative_to(tfdir)) for item in tfdir.rglob('*.tf')
              if '.terraform' not in item.relative_to(tfdir).parts}
    if not actual.issubset(allowed):
        raise PlanError('準備のあと、追加の Terraform ソースが見つかりました。')
    if require_dependencies:
        lock = tfdir / '.terraform.lock.hcl'
        if not lock.is_file() or lock.is_symlink():
            raise PlanError('Terraform プロバイダの lock ファイルがありません。')
        pattern = r'provider "registry\.terraform\.io/hashicorp/aws"\s*\{([^}]+)\}'
        match = re.search(pattern, lock.read_text())
        version = re.search(r'version\s*=\s*"([^"]+)"', match.group(1)) if match else None
        if not version or version.group(1) != preparation.get('aws_provider_version'):
            raise PlanError('AWS プロバイダの lock バージョンが準備資料と異なります。')
        modules = read_json(tfdir / '.terraform/modules/modules.json')
        vpc = [item for item in modules.get('Modules', []) if item.get('Key') == 'networkModule.vpc']
        if len(vpc) != 1 or vpc[0].get('Version') != preparation.get('vpc_module_version') or vpc[0].get('Source') != 'registry.terraform.io/terraform-aws-modules/vpc/aws':
            raise PlanError('VPC モジュールのインストールバージョンが準備資料と異なります。')
    return preparation


def check(condition, message):
    if not condition:
        raise PlanError(message)


def known(after, unknown, key, message):
    check(key in after and unknown.get(key) is not True, message)
    return after[key]


def ami_metadata(plan):
    result = {}
    def collect(module):
        for resource in module.get('resources', []):
            if resource.get('mode') == 'data' and resource.get('type') == 'aws_ami':
                values = resource.get('values', {})
                if isinstance(values.get('id'), str):
                    result[values['id']] = values
        for child in module.get('child_modules', []):
            collect(child)
    # Refreshed AMI data may only be present in prior_state for saved plans;
    # newer planned values/change values take precedence for the same AMI ID.
    collect(plan.get('prior_state', {}).get('values', {}).get('root_module', {}))
    collect(plan.get('planned_values', {}).get('root_module', {}))
    for resource in plan.get('resource_changes', []):
        if resource.get('mode') == 'data' and resource.get('type') == 'aws_ami':
            values = resource.get('change', {}).get('after', {}) or {}
            if isinstance(values.get('id'), str):
                result[values['id']] = values
    return result


def only_root_ami(metadata):
    if not isinstance(metadata, dict) or not metadata.get('root_device_name'):
        return False
    mappings = metadata.get('block_device_mappings')
    if not isinstance(mappings, list) or not mappings:
        return False
    roots = 0
    for mapping in mappings:
        if not isinstance(mapping, dict) or not isinstance(mapping.get('device_name'), str):
            return False
        ebs = mapping.get('ebs')
        # AWS 6.68 returns an EBS object. Retain the older one-element list
        # form only when its sole object is explicitly nonempty.
        if isinstance(ebs, list) and len(ebs) == 1 and isinstance(ebs[0], dict):
            ebs = ebs[0]
        if isinstance(ebs, dict) and ebs:
            if (mapping['device_name'] != metadata['root_device_name']
                    or mapping.get('virtual_name') or mapping.get('no_device')):
                return False
            roots += 1
        elif (mapping.get('ebs') == {} and mapping['device_name'] != metadata['root_device_name']
              and isinstance(mapping.get('virtual_name'), str)
              and re.fullmatch(r'ephemeral[0-9]+', mapping['virtual_name'])
              and not mapping.get('no_device')):
            # These explicitly declared instance-store mappings create no EBS
            # volumes; the fixed t3 instances have no instance-store disks.
            continue
        else:
            return False
    return roots == 1


def validate_plan(plan, preparation, *, now=None):
    """Fail closed on extra, changed, unknown, or publicly exposed resources."""
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    lifecycle, windows_instance_type = preparation_options(preparation)
    try:
        expires = datetime.fromisoformat(preparation['expires_at'].replace('Z', '+00:00'))
        created = datetime.fromisoformat(preparation['prepared_at'].replace('Z', '+00:00'))
    except (KeyError, ValueError, TypeError) as exc:
        raise PlanError('準備資料の有効期限が正しくありません。') from exc
    check(expires.tzinfo is not None and created.tzinfo is not None,
          '準備資料にタイムゾーンがありません。')
    check(utc_text(expires) == preparation['expires_at'] and utc_text(created) == preparation['prepared_at'],
          '準備資料の時刻は UTC Z 形式でなければなりません。')
    check(created <= now < expires and expires - created == timedelta(hours=lifecycle['planned_session_hours']),
          '準備資料が期限切れか、明示した計画期間と異なります。')
    region = checked_region(preparation.get('region'))
    whitelist(preparation.get('whitelist', ''))
    check(plan.get('terraform_version') == preparation.get('terraform_version') == TERRAFORM_VERSION,
          'Terraform の実行バージョンが固定値と異なります。')
    check(str(plan.get('format_version', '')).startswith('1.'), 'Terraform JSON plan の形式を確認してください。')
    check(plan.get('errored') is not True and plan.get('complete') is not False,
          '完全で正常な Terraform plan ではありません。')
    check(not plan.get('deferred_changes'), 'まだ確定していないリソース変更があります。')
    variables = plan.get('variables', {})
    expected_tags = {TAGS[0]: 'AegisLoop', TAGS[1]: preparation.get('range_id'),
                     TAGS[2]: preparation['expires_at']}
    check(variables.get('aws', {}).get('value', {}).get('region') == region,
          'plan の AWS リージョンが準備資料と異なります。')
    general = variables.get('general', {}).get('value', {})
    check(general.get('attack_range_id') == preparation.get('range_id') and
          general.get('key_name') == preparation.get('range_id') and
          general.get('ip_whitelist') == preparation.get('whitelist'),
          'plan の対象 UUID、キー名、許可アドレスが異なります。')
    hosts = variables.get('attack_range', {}).get('value')
    check(isinstance(hosts, list), 'plan に対象サーバーの変数がありません。')
    checked_template({'general': {'cloud_provider': 'aws'}, 'attack_range': hosts},
                     windows_instance_type=windows_instance_type)
    check('changeme123!' not in json.dumps(variables), 'plan に上流の既定パスワードが残っています。')
    changes = plan.get('resource_changes')
    check(isinstance(changes, list), 'リソース変更の一覧がない plan です。')
    amis = ami_metadata(plan)
    counts = {}
    seen = set()
    instance_summary = []
    specs = {
        'module.router.aws_instance.router': ('t3.small', 30, True, '10.0.1.10'),
        'module.attack_range_servers["splunk"].aws_instance.this': ('t3.xlarge', 60, False, '10.0.2.10'),
        'module.attack_range_servers["win"].aws_instance.this': (windows_instance_type, 60, False, '10.0.2.11'),
    }
    sg_specs = {
        'module.router.aws_security_group.default': [(22, 22, 'tcp', preparation['whitelist']),
                                                     (51820, 51820, 'udp', preparation['whitelist'])],
        'module.attack_range_servers["splunk"].aws_security_group.this': [(0, 0, '-1', VPC_CIDR)],
        'module.attack_range_servers["win"].aws_security_group.this': [(0, 0, '-1', VPC_CIDR)],
    }
    network_limits = {
        'aws_vpc': 1, 'aws_subnet': 2, 'aws_internet_gateway': 1, 'aws_eip': 1,
        'aws_nat_gateway': 1, 'aws_route_table': 2, 'aws_route': 2,
        'aws_route_table_association': 2, 'aws_default_network_acl': 1,
        'aws_default_route_table': 1, 'aws_default_security_group': 1,
    }
    network_names = {
        'aws_vpc.this[0]', 'aws_subnet.public[0]', 'aws_subnet.private[0]',
        'aws_internet_gateway.this[0]', 'aws_eip.nat[0]', 'aws_nat_gateway.this[0]',
        'aws_route_table.public[0]', 'aws_route_table.private[0]',
        'aws_route.public_internet_gateway[0]', 'aws_route.private_nat_gateway[0]',
        'aws_route_table_association.public[0]', 'aws_route_table_association.private[0]',
        'aws_default_network_acl.this[0]', 'aws_default_route_table.default[0]',
        'aws_default_security_group.this[0]',
    }
    for resource in changes:
        if resource.get('mode') == 'data':
            continue
        check(resource.get('mode') == 'managed', '不明なリソースモードです。')
        address, kind = resource.get('address'), resource.get('type')
        check(isinstance(address, str) and address not in seen, '重複しているか、正しくないリソースアドレスです。')
        seen.add(address)
        change = resource.get('change', {})
        check(change.get('actions') == ['create'], '既存リソースの変更・削除・置き換えは、固定された範囲ではありません。')
        after, unknown = change.get('after'), change.get('after_unknown', {})
        check(isinstance(after, dict) and isinstance(unknown, dict), 'リソースの計画値が正しくありません。')
        counts[kind] = counts.get(kind, 0) + 1
        if kind == 'aws_instance':
            check(address in specs, '許可していない EC2 サーバーが追加されています。')
            instance, size, public, private_ip = specs[address]
            check(known(after, unknown, 'instance_type', 'EC2 タイプが未確定です。') == instance, 'EC2 タイプが固定された構成と異なります。')
            check(known(after, unknown, 'associate_public_ip_address', 'EC2 のパブリック IP 条件が未確定です。') is public,
                  'Router 以外の EC2 にパブリック IP が設定されています。')
            check(known(after, unknown, 'disable_api_termination', 'EC2 の終了保護の条件が未確定です。') is False,
                  'EC2 の終了保護が有効だと、計画したリソースの削除を実行できません。')
            check(known(after, unknown, 'private_ip', 'EC2 のプライベート IP が未確定です。') == private_ip,
                  'EC2 のプライベート IP が固定された構成と異なります。')
            ami = known(after, unknown, 'ami', '実際の AMI が未確定です。')
            check(isinstance(ami, str) and re.fullmatch(r'ami-[0-9a-f]{8,17}', ami) and only_root_ami(amis.get(ami)),
                  '選択された AMI、または AMI のディスク条件を確認できません。')
            blocks = after.get('root_block_device')
            check(isinstance(blocks, list) and len(blocks) == 1, 'EC2 ルートディスクの条件が未確定です。')
            block = blocks[0]
            block_unknown = unknown.get('root_block_device', [{}])
            check(block_unknown is not True, 'EC2 ルートディスクが未確定です。')
            if isinstance(block_unknown, list):
                block_unknown = block_unknown[0] if block_unknown else {}
            check(isinstance(block_unknown, dict), 'EC2 ルートディスクの条件を確認してください。')
            for field in ('volume_size', 'volume_type', 'encrypted', 'delete_on_termination'):
                known(block, block_unknown, field, 'EC2 ルートディスクの必須条件が未確定です。')
            check(block.get('volume_size') == size and block.get('volume_type') == 'gp3'
                  and block.get('encrypted') is True and block.get('delete_on_termination') is True,
                  'EC2 ディスクの容量・種類・暗号化・終了時削除の条件が異なります。')
            check(not after.get('ebs_block_device'), '追加の EBS ディスクは固定された範囲ではありません。')
            if unknown.get('ebs_block_device'):
                # AWS marks the optional/computed EBS set unknown on a fresh
                # instance. The already resolved AMI mappings must prove that
                # it contains only the separately checked root volume.
                check(only_root_ami(amis.get(after.get('ami'))),
                      'AMI の追加ディスクの有無が未確定です。')
            volume_tags = known(after, unknown, 'volume_tags', 'EC2 ディスクの所有タグが未確定です。')
            check(isinstance(volume_tags, dict) and all(volume_tags.get(key) == value for key, value in expected_tags.items()),
                  'EC2 ディスクの所有タグまたは有効期限タグが欠落しています。')
            instance_summary.append({'name': address, 'instance_type': instance, 'root_gib': size,
                                     'public_ip_associated': public, 'resolved_ami_id': ami})
        elif kind == 'aws_security_group':
            check(address in sg_specs, '許可していないセキュリティグループです。')
            ingress = known(after, unknown, 'ingress', '受信ルールが未確定です。')
            check(isinstance(ingress, list) and len(ingress) == len(sg_specs[address]), '受信ルールの数が異なります。')
            actual_rules = []
            for rule in ingress:
                cidrs = rule.get('cidr_blocks')
                check(isinstance(cidrs, list) and len(cidrs) == 1 and not rule.get('ipv6_cidr_blocks')
                      and not rule.get('prefix_list_ids') and not rule.get('security_groups') and not rule.get('self'),
                      '許可していない受信元が含まれています。')
                actual_rules.append((rule.get('from_port'), rule.get('to_port'), rule.get('protocol'), cidrs[0]))
            check(set(actual_rules) == set(sg_specs[address]), 'パブリックまたはプライベートの受信ルールが、固定された範囲と異なります。')
        else:
            prefix = 'module.networkModule.module.vpc.'
            check(address.startswith(prefix) and address[len(prefix):] in network_names and kind in network_limits,
                  '承認していない追加リソースです。')
            check(counts[kind] <= network_limits[kind], 'ネットワークリソースの数が固定された範囲を超えています。')
            if kind == 'aws_vpc':
                check(known(after, unknown, 'cidr_block', 'VPC CIDR が未確定です。') == VPC_CIDR,
                      'VPC CIDR が固定された構成と異なります。')
            if kind == 'aws_subnet':
                cidr = known(after, unknown, 'cidr_block', 'サブネット CIDR が未確定です。')
                expected_cidr = '10.0.1.0/24' if address.endswith('public[0]') else '10.0.2.0/24'
                check(cidr == expected_cidr, '承認していないサブネットです。')
                check(known(after, unknown, 'map_public_ip_on_launch', 'サブネットのパブリック IP 条件が未確定です。') is False,
                      'サブネットのパブリック IP 自動割り当てが有効です。')
                check(after.get('assign_ipv6_address_on_creation') in (False, None) and
                      not unknown.get('assign_ipv6_address_on_creation'), 'IPv6 の自動割り当ては固定された範囲ではありません。')
            if kind == 'aws_route':
                check(known(after, unknown, 'destination_cidr_block', 'ルートの範囲が未確定です。') == '0.0.0.0/0'
                      and not after.get('destination_ipv6_cidr_block'), '承認していないルートです。')
            if kind == 'aws_eip':
                check(known(after, unknown, 'domain', 'EIP の種類が未確定です。') == 'vpc', 'EIP の種類が異なります。')
            if kind == 'aws_nat_gateway':
                check(known(after, unknown, 'connectivity_type', 'NAT の種類が未確定です。') == 'public', 'NAT の種類が異なります。')
            if kind in ('aws_default_security_group', 'aws_default_network_acl', 'aws_default_route_table'):
                # Default network objects must not expand public connectivity.
                if kind == 'aws_default_security_group':
                    check(not after.get('ingress') and not unknown.get('ingress'), 'VPC のデフォルトセキュリティグループに受信ルールが追加されています。')
        if kind not in ('aws_route', 'aws_route_table_association'):
            # AWS routes and route-table associations do not support tags.
            tags = after.get('tags_all')
            unknown_tags = unknown.get('tags_all', {})
            check(unknown_tags is not True and isinstance(tags, dict) and
                  all(tags.get(key) == value for key, value in expected_tags.items()),
                  '識別タグまたは有効期限タグが欠落しているか、未確定です。')
            if isinstance(unknown_tags, dict):
                check(not any(unknown_tags.get(key) for key in expected_tags), '必須の所有タグが未確定です。')
    for kind, count in {'aws_instance': 3, 'aws_security_group': 3, 'aws_vpc': 1, 'aws_subnet': 2,
                        'aws_internet_gateway': 1, 'aws_eip': 1, 'aws_nat_gateway': 1,
                        'aws_route_table': 2, 'aws_route': 2, 'aws_route_table_association': 2}.items():
        check(counts.get(kind) == count, '必須リソースの数が固定された構成と異なります: ' + kind)
    check(set(specs).issubset(seen) and set(sg_specs).issubset(seen), '必須のサーバーまたはセキュリティグループがありません。')
    warnings = ['構造レビューは、IAM 作成権限や実際のコスト上限を証明しません。',
                'SSH キーと S3 backend はまだ作成していない事前 plan です。',
                '公式 build は、この saved plan を自動では適用しません。']
    if lifecycle['lifecycle_mode'] == 'manual':
        warnings.append('手動終了の計画です。有効期限タグは終了予約ではなく、ユーザーが全リソースを直接削除する必要があります。')
    else:
        warnings.append('有効期限タグだけではリソースは終了しません。終了の仕組みを別途検証してください。')
    if windows_instance_type == 't3.medium':
        warnings.append('Windows 4 GiB 構成のロール導入と性能は、実際のホストで別途検証する必要があります。')
    return {
        'checked_at': utc_text(now), 'range_id': preparation['range_id'], 'region': region,
        'structural_plan_checks_passed': True, 'resource_counts': counts,
        'instances': sorted(instance_summary, key=lambda item: item['name']), 'root_storage_gib': 150,
        'estimated_public_ipv4_count': 2, 'expires_at': preparation['expires_at'],
        'source_commit': preparation['upstream_commit'], 'ttl_scheduler_verified': False,
        **lifecycle, 'windows_instance_type': windows_instance_type,
        'daily_budget_usd': preparation.get('daily_budget_usd', 10),
        'cost_cap_guaranteed': False, 'ssh_key_imported_by_this_check': False,
        's3_backend_created_by_this_check': False, 'cloud_resources_provisioned_by_this_check': False,
        'warnings': warnings,
    }


def main():
    parser = argparse.ArgumentParser(description='AWS Windows 単一対象の非公開な事前 plan の準備とレビュー')
    commands = parser.add_subparsers(dest='command', required=True)
    initial = commands.add_parser('prepare')
    initial.add_argument('--whitelist', required=True)
    initial.add_argument('--region', default=REGION, choices=ALLOWED_REGIONS)
    initial.add_argument('--lifecycle-mode', default='automatic', choices=LIFECYCLE_MODES)
    initial.add_argument('--session-hours', default=4, type=int)
    initial.add_argument('--windows-instance-type', default='t3.large', choices=WINDOWS_INSTANCE_TYPES)
    initial.add_argument('--aws-provider-version', required=True)
    initial.add_argument('--vpc-module-version', required=True)
    review = commands.add_parser('validate-plan')
    review.add_argument('plan_json', type=Path)
    review.add_argument('--preparation', type=Path, required=True)
    try:
        args = parser.parse_args()
        if args.command == 'prepare':
            path = prepare(args.whitelist, args.aws_provider_version, args.vpc_module_version,
                           region=args.region, ttl_hours=args.session_hours,
                           lifecycle_mode=args.lifecycle_mode,
                           windows_instance_type=args.windows_instance_type)
            print('非公開の準備資料:', path)
            print('Terraform と AWS の操作は実行していません。plan の検証と終了方式の確認が必要です。')
        else:
            preparation = verify_preparation(args.preparation)
            report = validate_plan(read_json(args.plan_json), preparation)
            report['plan_json_sha256'] = sha256(args.plan_json)
            report['provider_lock_sha256'] = sha256(args.preparation.parent / 'terraform/.terraform.lock.hcl')
            output = args.preparation.parent / ('review-' + secrets.token_hex(4) + '.json')
            private_write(output, json_bytes(report))
            print('事前 plan の構造レビューに合格しました。サーバー 3 台、gp3 合計 150 GiB、NAT 1 個。')
            print('非公開のレビュー記録:', output)
            print('リソース作成、コスト上限、自動終了が検証された状態ではありません。')
    except (PlanError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print(str(exc) if isinstance(exc, PlanError) else '準備とレビューに失敗しました。非公開ファイルと固定ソースを確認してください。', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
