#!/usr/bin/env python3
"""Offline controller policy for one TTL deployment, with admin-created roles.

This is a policy for the specifically named controller APIs, not an SDK-source
or Terraform-plan baseline. It never discovers credentials, calls AWS, or
uploads policies. Runtime role policies come from the separately reviewed TTL
bundle; the controller cannot create roles or edit their policies.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('aegis_ttl', Path(__file__).with_name('aws_ttl.py'))
ttl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ttl)
STATE = Path(__file__).resolve().parents[2] / '.local-runtime/attack-range'
SAR_ROOT = 'https://servicereference.us-east-1.amazonaws.com/v1'


def documents(session, *, ttl_bundle='<TTL_BUNDLE>'):
    ttl.runtime.validate_session(session)
    identifier, account, region = (session[key] for key in ('session_id', 'account_id', 'region'))
    name = 'aegisloop-ttl-' + identifier
    cleanup_role = f'arn:aws:iam::{account}:role/{name}-cleanup'
    scheduler_role = f'arn:aws:iam::{account}:role/{name}-scheduler'
    function = f'arn:aws:lambda:{region}:{account}:function:{name}'
    group = f'arn:aws:scheduler:{region}:{account}:schedule-group/{name}'
    schedule = f'arn:aws:scheduler:{region}:{account}:schedule/{name}/expiry'
    log_group = f'arn:aws:logs:{region}:{account}:log-group:/aws/lambda/{name}'
    quota = f'arn:aws:servicequotas:{region}:{account}:ec2/L-1216C47A'
    tags = {ttl.runtime.OWNER_TAG: identifier, ttl.runtime.EXPIRY_TAG: session['expires_at']}
    regional = {'StringEquals': {'aws:RequestedRegion': region}}
    creation = {'StringEquals': {'aws:RequestedRegion': region,
                                **{'aws:RequestTag/' + key: value for key, value in tags.items()}},
                'ForAllValues:StringEquals': {'aws:TagKeys': list(tags)},
                'Null': {'aws:TagKeys': 'false'},
                'DateLessThan': {'aws:CurrentTime': session['expires_at']}}

    def statement(sid, actions, resources, condition=None):
        result = {'Sid': sid, 'Effect': 'Allow', 'Action': actions, 'Resource': resources}
        if condition:
            result['Condition'] = condition
        return result

    policy = {'Version': '2012-10-17', 'Statement': [
        statement('ReadTwoAdminCreatedRoles', ['iam:GetRole', 'iam:GetRolePolicy',
                                              'iam:ListRolePolicies', 'iam:ListAttachedRolePolicies'],
                  [cleanup_role, scheduler_role]),
        statement('PassCleanupRoleOnlyToLambda', ['iam:PassRole'], [cleanup_role],
                  {'StringEquals': {'iam:PassedToService': 'lambda.amazonaws.com'}}),
        statement('PassSchedulerRoleOnlyToScheduler', ['iam:PassRole'], [scheduler_role],
                  {'StringEquals': {'iam:PassedToService': 'scheduler.amazonaws.com'}}),
        statement('CreateOneTaggedFunctionBeforeExpiry', ['lambda:CreateFunction', 'lambda:TagResource'],
                  [function], creation),
        statement('InspectAndInvokeOneFunction', ['lambda:GetFunctionConfiguration', 'lambda:InvokeFunction'],
                  [function], regional),
        statement('CreateOneTaggedLogGroupBeforeExpiry',
                  ['logs:CreateLogGroup', 'logs:TagLogGroup', 'logs:TagResource'],
                  [log_group, log_group + ':*'], creation),
        statement('SetOneLogGroupRetention', ['logs:PutRetentionPolicy'],
                  [log_group, log_group + ':*'], regional),
        statement('CreateOneTaggedScheduleGroupBeforeExpiry',
                  ['scheduler:CreateScheduleGroup', 'scheduler:TagResource'], [group], creation),
        statement('ReadOneScheduleGroup', ['scheduler:GetScheduleGroup'], [group], regional),
        statement('CreateOneExpiryScheduleBeforeExpiry', ['scheduler:CreateSchedule'], [schedule],
                  regional | {'DateLessThan': {'aws:CurrentTime': session['expires_at']}}),
        statement('ReadOneExpirySchedule', ['scheduler:GetSchedule'], [schedule], regional),
        statement('ReadStandardOnDemandVcpuQuota', ['servicequotas:GetServiceQuota'], [quota],
                  {'StringEquals': {'aws:RequestedRegion': region, 'servicequotas:service': 'ec2'}}),
    ]}
    policy_size = len(json.dumps(policy, separators=(',', ':')))
    if policy_size > 6144:
        raise ValueError('Controller policy exceeds the customer managed policy size limit')
    review = {
        'session_id': identifier, 'account_id': account, 'region': region,
        'expires_at': session['expires_at'], 'cloud_calls_performed': False,
        'policy_uploaded': False, 'admin_precreated_runtime_roles_required': True,
        'runtime_role_arns': [cleanup_role, scheduler_role], 'required_creation_tags': tags,
        'expected_inline_policy_names': ['aegisloop-session-runtime'],
        'expected_attached_managed_policy_arns': [], 'complete_trust_document_match_required': True,
        'function_arn': function, 'schedule_group_arn': group, 'schedule_arn': schedule,
        'log_group_arn': log_group, 'reviewed_ttl_runtime_policies_required': True,
        'scope': 'TTL installation, exact lookup and one EC2 vCPU quota read; no Terraform or EC2 provisioning',
        'quota_arn': quota, 'planned_additional_standard_vcpus': 8,
        'managed_policy_compact_character_count': policy_size,
        'recommended_attachment': 'administrator-created customer managed policy',
        'requirements': [
            'An administrator first creates the two roles using the separately reviewed TTL trust and runtime policies.',
            'Each role must have exactly the expected inline policy, zero attached managed policies and the complete matching trust document.',
            'The controller policy cannot create roles, edit role policies, or attach managed policies.',
            'Function, log-group and schedule-group creation must send exactly the two required tags.',
            'Use GetFunctionConfiguration; GetFunction and broad account/list operations are not permitted.',
            'Create a standard on-demand ZIP function without Layers, VPC configuration or CapacityProviderConfig.',
            'This document intentionally does not permit policy upload or change any principal permissions.',
            'An IAM user inline policy cannot hold this document; use a customer managed policy created by the administrator.',
            'GetServiceQuota is read only; no quota increase request or unrelated quota access is permitted.',
            'The policy is review material; actual IAM evaluation and remote inspect remain required.',
        ],
        'sar_sources': [f'{SAR_ROOT}/{service}/{service}.json' for service in ('iam', 'lambda', 'logs', 'scheduler', 'servicequotas')],
        'named_api_operations': {
            'iam': ['GetRole', 'GetRolePolicy', 'ListRolePolicies', 'ListAttachedRolePolicies'],
            'lambda': ['CreateFunction', 'GetFunctionConfiguration', 'Invoke'],
            'logs': ['CreateLogGroup', 'PutRetentionPolicy'],
            'scheduler': ['CreateScheduleGroup', 'CreateSchedule', 'GetScheduleGroup', 'GetSchedule'],
            'servicequotas': ['GetServiceQuota'],
        },
    }
    prefix = ['aws', '--profile', '<ADMIN_PROFILE>', '--region', region, '--no-cli-pager']
    role_commands = []
    for suffix, stem in (('cleanup', 'lambda'), ('scheduler', 'scheduler')):
        role_name = name + '-' + suffix
        role_commands.extend([
            prefix + ['iam', 'create-role', '--role-name', role_name,
                      '--assume-role-policy-document', 'file://' + str(ttl_bundle) + '/' + stem + '-trust.json',
                      '--description', 'One reviewed AegisLoop session runtime role'],
            prefix + ['iam', 'put-role-policy', '--role-name', role_name,
                      '--policy-name', 'aegisloop-session-runtime',
                      '--policy-document', 'file://' + str(ttl_bundle) + '/' + stem + '-policy.json'],
            prefix + ['iam', 'get-role', '--role-name', role_name],
            prefix + ['iam', 'get-role-policy', '--role-name', role_name,
                      '--policy-name', 'aegisloop-session-runtime'],
            prefix + ['iam', 'list-role-policies', '--role-name', role_name],
            prefix + ['iam', 'list-attached-role-policies', '--role-name', role_name],
        ])
    recipe = {
        'session_id': identifier, 'account_id': account, 'region': region,
        'expires_at': session['expires_at'], 'executed': False, 'commands_are_argv_arrays': True,
        'administrator_only': True, 'commands': role_commands,
        'before_execution': [
            'Review lambda-trust/policy and scheduler-trust/policy in the exact TTL bundle.',
            'Replace <ADMIN_PROFILE> with an administrator-authorized profile for the stated account.',
            'Confirm account identity and session expiry; these commands are not executed by the generator.',
            'Do not overwrite roles that already exist; compare their complete trust/policy documents first.',
            'Verify exactly one inline policy named aegisloop-session-runtime and zero attached managed policies per role.',
            'Attach controller-policy.json to the actual controller principal using the administrator workflow.',
            'Do not grant the controller CreateRole or PutRolePolicy.',
            'Save the accepted roles and controller policy as private deployment evidence.',
        ],
    }
    guide = (
        'Attack Range AWS セッション管理者の準備手順\n\n'
        f'対象アカウント: {account}\nリージョン: {region}\nセッション: {identifier}\n有効期限(UTC): {session["expires_at"]}\n\n'
        'この資料はレビュー用です。生成処理は AWS 操作や権限変更を行いません。\n'
        '既存の攻撃範囲の実行アカウントに AdministratorAccess を追加しません。\n\n'
        '1. 管理者が TTL bundle の lambda-trust.json/lambda-policy.json と\n'
        '   scheduler-trust.json/scheduler-policy.json を先に確認します。\n'
        '2. 管理者が次のロールを 2 つ作成します。既存の場合は上書きせず、\n'
        '   信頼ポリシーとすべての権限ポリシーがレビュー資料と一致するか確認します。\n'
        f'   {name}-cleanup\n   {name}-scheduler\n'
        '   CLI 操作の順序は admin-roles-recipe.json に引数配列として記録されています。\n'
        '   各ロールには aegisloop-session-runtime インラインポリシーが 1 つだけあり、\n'
        '   アタッチされた管理ポリシーは 0 個でなければなりません。信頼ポリシー全体とインラインポリシーの\n'
        '   内容も、確認した TTL 資料と完全に一致する必要があります。\n'
        '3. 管理者が controller-policy.json でカスタマー管理型 IAM ポリシーを作成し、\n'
        '   実際の Attack Range 実行プリンシパルにアタッチします。CLI profile 名と IAM\n'
        '   ユーザー/ロール名は異なり得るため、実際のプリンシパル ARN を先に確認します。\n'
        f'   ポリシーサイズ: {policy_size}/6144文字。IAM ユーザーインラインポリシーの上限 2048文字を超えるため、\n'
        '   ユーザーインラインポリシーとしてはアタッチしません。\n'
        '4. 実行アカウントで、ロールの信頼ポリシー全体、インラインポリシーの一覧と内容、アタッチされた\n'
        '   管理ポリシー一覧を照会し、上記の条件を独立して確認したあと、TTL function、\n'
        '   log group、schedule group および expiry schedule を作成します。関数は\n'
        '   Layers/VPC/CapacityProviderConfig のない通常の Python ZIP 方式です。\n'
        '   関数・log group・schedule group の作成リクエストには、次の 2 つのタグだけを入れます。\n'
        f'   AegisLoopSession={identifier}\n   AegisLoopExpiresAt={session["expires_at"]}\n'
        '5. Lambda inspect の同期呼び出し結果に FunctionError がなく、inspect_complete であり、\n'
        '   errors/pending がないこと、および作成前に有料リソースがないことまで検証します。\n'
        '6. EC2 Standard On-Demand vCPU 上限(L-1216C47A)を照会します。\n'
        '   既存の使用量を除いた余裕が、今回の構成の 8 vCPU 以上である必要があります。\n'
        '   余裕がなければ、有料の Terraform apply は進めません。\n'
        '7. 検証済みの保存 plan の SHA と、すべての所有タグおよび有効期限タグが一致し、まだ\n'
        '   期限切れでないことを確認したあとでのみ、実行担当者が適用します。\n\n'
        '許可されたコントローラのドキュメントは、ロールやプリンシパルの権限を変更できません。Terraform および\n'
        'EC2 作成権限はこのポリシーに含まれないため、別途検証する必要があります。\n'
    )
    return {'controller-policy.json': policy, 'controller-review.json': review,
            'admin-roles-recipe.json': recipe, 'admin-instructions.txt': guide}


def write_artifacts(session, destination, *, ttl_bundle='<TTL_BUNDLE>'):
    data = documents(session, ttl_bundle=ttl_bundle)
    path = Path(destination)
    if STATE.is_symlink():
        raise ValueError('Private runtime directory cannot be a symbolic link')
    if path.is_symlink() or path.exists():
        raise ValueError('Use a new private output directory; no existing files are replaced')
    if not path.resolve().is_relative_to(STATE.resolve()):
        raise ValueError('Controller review files must remain inside the ignored private runtime directory')
    os.umask(0o077)
    path.mkdir(parents=True, mode=0o700)
    path.chmod(0o700)
    for name, value in data.items():
        file = path / name
        file.write_text(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2) + '\n')
        file.chmod(0o600)
    return path


def main():
    parser = argparse.ArgumentParser(description='Offline exact-session TTL controller permission review')
    parser.add_argument('--session', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.session.is_symlink() or args.session.stat().st_size > 16384:
            raise ValueError('Invalid session document')
        write_artifacts(json.loads(args.session.read_bytes()), args.output, ttl_bundle=args.session.parent.resolve())
    except (ValueError, TypeError, OSError):
        print('コントローラ権限資料の生成に失敗しました。セッションと非公開の出力パスを確認してください。')
        return 1
    print('レビュー用コントローラ権限資料の生成が完了しました。AWS の呼び出しと権限変更は行っていません。')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
