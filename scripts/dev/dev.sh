#!/usr/bin/env bash
# 開発モード: バックエンド(:8787) とトラフィックプロキシ(:8788) を、フロントエンドの next dev(:5173) と一緒に起動します。
# フロントエンドの /api はバックエンドへリバースプロキシされます。Ctrl-C でまとめて終了します。
#
# 単一バイナリ（フロントエンド内蔵）の方式は README の「単一バイナリ」の節を参照してください。このスクリプトは使いません。
set -euo pipefail
cd "$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"

# 終了時に、このプロセスグループの子プロセス（バックエンド + フロントエンド）をすべて止めます。
cleanup() { kill 0 2>/dev/null || true; }
trap cleanup EXIT INT TERM

# バックエンド（通常の go run。フロントエンドは内蔵しない）。同時 work agent 数は「システム設定」で設定します。
go run ./cmd/liminwall -addr :8787 -proxy 127.0.0.1:8788 &

# フロントエンドのホットリロード（Next の dev server。/api は :8787 へリバースプロキシ）。
( cd web && npm run dev ) &

echo "[dev] バックエンド :8787 / プロキシ :8788 / フロントエンド http://localhost:5173  （Ctrl-C で終了）"
wait
