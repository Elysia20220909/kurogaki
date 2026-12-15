#!/usr/bin/env python3
"""Export existing practice logs for a finding's latest completed file verification."""

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "evidence-local" / "juice-shop-defense"
KST = timezone(timedelta(hours=9), "KST")
SPEC = importlib.util.spec_from_file_location("practice_export", ROOT / "scripts" / "lab" / "practice-export-evidence.py")
EXPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORTER)


def finding_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", value):
        raise argparse.ArgumentTypeError("脆弱性番号は正の整数で入力してください。")
    result = int(value)
    if result > 9223372036854775807:
        raise argparse.ArgumentTypeError("脆弱性番号が大きすぎます。")
    return result


def read_latest(identifier):
    identifier = finding_id(str(identifier))
    # Select the latest execution before checking its state. Never fall back to
    # an older completed execution when the newest one is still running.
    query = f"""
WITH latest AS (
  SELECT id, source_kind, correlation_id, retest_id, retest_snapshot
  FROM finding_defense_executions
  WHERE finding_id = {identifier}
  ORDER BY id DESC LIMIT 1
), resolved AS (
  SELECT e.id, e.source_kind, e.correlation_id,
    CASE WHEN e.retest_snapshot->>'status' IN ('completed','failed','stopped')
      THEN e.retest_snapshot
      ELSE COALESCE(to_jsonb(r)-'snapshot', e.retest_snapshot) END AS retest
  FROM latest e LEFT JOIN finding_retests r ON r.id = e.retest_id
)
SELECT json_build_object('execution_id', id, 'source_kind', source_kind,
  'verification_id', correlation_id, 'status', retest->>'status',
  'created_at', retest->>'created_at', 'started_at', retest->>'started_at',
  'finished_at', retest->>'finished_at') FROM resolved;
"""
    try:
        result = subprocess.run(
            ["docker", "exec", "-e", "PGOPTIONS=-c default_transaction_read_only=on",
             "liminwall-local-postgres-1", "psql", "-X", "-q", "-t", "-A",
             "-v", "ON_ERROR_STOP=1", "-U", "liminwall", "-d", "liminwall", "-c", query],
            check=True, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        raise EXPORTER.ExportError("ローカル Liminwall データベースを読めませんでした。Docker と Liminwall の実行状態を確認してください。") from exc
    if not result.stdout.strip():
        raise EXPORTER.ExportError("この脆弱性の防御検証実行がありません。画面でファイル方式を先に実行してください。")
    try:
        record = json.loads(result.stdout)
    except ValueError as exc:
        raise EXPORTER.ExportError("実行情報を読めませんでした。エクスポートを中断します。") from exc
    if not isinstance(record, dict):
        raise EXPORTER.ExportError("実行情報の形式が正しくありません。")
    return record


def export_window(record):
    if record.get("source_kind") != "file":
        raise EXPORTER.ExportError("最新の実行がファイル方式ではありません。ファイル方式で新しい防御検証を実行してください。")
    if record.get("status") != "completed":
        raise EXPORTER.ExportError("最新の実行が正常完了していません。実行中なら待ち、失敗・中断なら新しく実行してください。")
    started = record.get("started_at")
    if started is None:
        started = record.get("created_at")
    try:
        started = EXPORTER.timestamp(started)
        finished = EXPORTER.timestamp(record.get("finished_at"))
    except EXPORTER.ExportError as exc:
        raise EXPORTER.ExportError("実行の開始・終了時刻がないか正しくないため、書き出せません。") from exc
    if finished < started:
        raise EXPORTER.ExportError("実行の終了時刻が開始時刻より前です。")
    # Match the upload form while covering fractional completion seconds.
    return started.replace(microsecond=0) - timedelta(seconds=30), finished.replace(microsecond=0) + timedelta(seconds=61)


def main():
    parser = argparse.ArgumentParser(description="脆弱性の最新ファイル防御検証に対応する、実際のローカルログを書き出します。")
    parser.add_argument("finding_id", type=finding_id, help="脆弱性詳細 URL の id（例: 3）")
    args = parser.parse_args()
    try:
        record = read_latest(args.finding_id)
        start, end = export_window(record)
        now = datetime.now(timezone.utc)
        if now < end + timedelta(seconds=5):
            ready = (end + timedelta(seconds=5)).astimezone(KST).strftime("%H:%M:%S")
            raise EXPORTER.ExportError(f"終了後のログ収集中です。日本時間（UTC+9）{ready} 以降に同じコマンドを再実行してください。")
        execution_id = record.get("execution_id")
        if type(execution_id) is not int or execution_id <= 0:
            raise EXPORTER.ExportError("防御検証の実行番号が正しくありません。")
        if not isinstance(record.get("verification_id"), str):
            raise EXPORTER.ExportError("防御検証の識別子が正しくありません。")
        output = EVIDENCE / f"execution-{execution_id}-{now.strftime('%Y%m%dT%H%M%S%fZ')}"
        manifest = EXPORTER.export_evidence(
            EVIDENCE / "logs", record.get("verification_id"), start, end, output, now=now)
    except EXPORTER.ExportError as exc:
        print(f"エクスポート中断: {exc}", file=sys.stderr)
        print("収集終了の直後なら 5 秒後に再実行してください。収集開始の遅延・再起動・空白があったなら、新しい防御検証が必要です。", file=sys.stderr)
        return 1
    except OSError:
        print("エクスポート中断: ログの読み取りまたはファイル保存に失敗しました。ファイル権限と空き容量を確認してください。", file=sys.stderr)
        return 1
    print(f"防御検証の実行 #{execution_id} の実際のログを保存しました。")
    print(f"フォルダ: {output}")
    print(f"監査ファイル: audit.jsonl（{manifest['counts']['audit']} 件）")
    print(f"アラートファイル: alerts.jsonl（{manifest['counts']['alert']} 件）")
    print("範囲・完全性の記録: manifest.json")
    print(f"収集開始（日本時間 UTC+9）: {start.astimezone(KST).isoformat()}")
    print(f"収集終了（日本時間 UTC+9）: {end.astimezone(KST).isoformat()}")
    print("同じ実行のファイル登録画面に二つの JSONL を上げ、上の収集範囲を入力してください。")
    print("全体範囲の収集確認は、このローカルプロキシの /ftp 検知ルールにだけ該当します。")
    if not manifest["counts"]["audit"]:
        print("この実行の監査ログは 0 件です。検知の有無を確定できません。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
