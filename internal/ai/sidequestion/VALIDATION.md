# `/btw` 検証記録

日本語 · [中文](VALIDATION.zh.md)

日付: 2026-09-10。ブランチ: `codex/btw-side-question`。基準コミット（baseline）: `8dae851b9b622f2ff2631f332fde9719d0b16fba`。

> この文書は、原文の中国語文書（`VALIDATION.zh.md`）を日本語に訳したものです。上流（upstream）リポジトリの変更と照合しやすいよう、原文はそのまま残します。

独立した PostgreSQL のテスト DB とデータディレクトリを使いました。実際のモデル資格情報は独立したテスト環境にだけ注入し、コードやこの記録には書かず、製品の既定モデルも変えませんでした。Go 1.26.3、norma v0.3.6、Next.js 16.2.9。

実際のモデル対話、返却オブジェクト、エンジニアリングの断定、Qwen の原文審査テキストは [validation-2026-09-10.json](validation-2026-09-10.json) に保存しており、その中に API 資格情報はありません。

## エンジニアリング検査

次の項目はすべて通過し、括弧内は根拠のテストです。

- 構造化メッセージとツール引数の深いコピー: 通過（根拠 `TestCheckpointDeepCopyAndBoundaries`）。
- 要約・圧縮リクエストが上書きしないこと、完結した応答と終了状態の発行、生成途中の半分の応答の除外: 通過（根拠 `TestCheckpointDeepCopyAndBoundaries`、`TestSnapshotExcludesPartialStreamAndSelectsPoolMember`）。
- 実際のモデルプール構成員の身元: 通過（根拠 `TestSnapshotExcludesPartialStreamAndSelectsPoolMember`）。
- ツールの対合わせ、20 組の再生、予算の削減と超過エラー: 通過（根拠 `TestBuildRequestCompactionToolPairingAndBudget`）。
- メインとちょっと質問の並列実行、双方向のキャンセル隔離: 通過（根拠: ブロッキング方式の Provider、`TestMainSideConcurrencyAndIndependentCancellation`）。
- ツール実行なし、ストリーミング・非ストリーミング、失敗時点の既存使用量: 通過（根拠 `TestServiceNoToolsAndUsageOnFailure`）。
- 実際の norma ChatAgent とローカル Read ツール、メイン transcript・アクティビティの隔離: 通過（根拠 `TestSideActualChatCheckpointToolResultAndTranscriptIsolation` のストリーミング・非ストリーミングの下位事例）。
- 永続化、ページ分け、冪等性、再起動後の部分応答の保存: 通過（根拠 `TestSideHistoryIdempotencyPagingAndRecovery`）。
- クリアと遅れた書き込みの競合、親リソースの削除、バージョン比較: 通過（根拠 `TestSideClearLateWritersAndDeletedParent`）。
- MainAgent・Worker のアーカイブと復元（v1・v2・v3）: 通過（根拠 `TestSideTaskArchiveVersions`）。
- 三つの親インターフェース、認証、リソースの帰属、Worker の論理削除: 通過（根拠 `TestSideHTTPGlobalLimitTaskWorkerAndDeletion`、`TestSideCheckpointPersistsBeforeAdmissionAndRestart`）。
- 忙しいメインセッションでもちょっと質問ができること、独立した SSE の再接続・切断、キャンセル、クリア: 通過（根拠 `TestSideHTTPBusyIsolationClearAndReconnect`）。
- 親セッションあたり 1 個・全体で 4 個の同時実行: 通過（根拠: 二つの `TestSideHTTP…` 事例）。
- 送信前のスナップショット保存、再起動後の続きの質問、古いセッションがスナップショットを偽造できないこと: 通過（根拠 `TestSideCheckpointPersistsBeforeAdmissionAndRestart`）。
- キャッシュにある設定が削除されるかモデルが変わると、続行を拒否する: 通過（根拠 `TestSideRejectsDeletedOrChangedCachedProfile`）。
- アーカイブの前にキャンセルし、最終応答と使用量が保存されるのを待つ: 通過（根拠 `TestSideTaskDrainPersistsBeforeArchive`）。
- ストリーミングの消費者が早くキャンセルしても、使用量を一度だけ記録し、ちょっと質問に帰属する: 通過（根拠 `TestSideUsageRecordedOnceOnConsumerCancellation`）。
- 再起動で自動復元された Worker・deadline の実行コンテキストが、引き続き新しいスナップショットを発行する: 通過（根拠 `TestSideRestoredWorkerRuntimePublishesNewCheckpoint`）。
- 関連パッケージの race 検査: 通過（根拠: 下のコマンド）。
- TypeScript とプロダクションビルド: 通過（根拠 `npx tsc --noEmit`、`npm run build`）。
- 新しく追加したフロントエンドモジュールの Biome 検査: 通過（根拠 `biome check`、新しいモジュール 3 つ）。

別に捨ててよいデータベースに `LIMINWALL_PG_DSN` を設定すると、自動検査を再現できます（運用 DB を指さないでください）:

```sh
go test -race ./agent ./db ./server ./sidequestion ./llmrec ./llmpool \
  -run 'Test(Side|Checkpoint|Snapshot|BuildRequest|Service|MainSide|CaptureRun|TaskArchive|CompleteForwards|StopIntent|CancelIntent)' -count=1
cd web
npx tsc --noEmit
npx biome check src/lib/side-questions.ts src/hooks/use-side-questions.ts src/components/side-question-workspace.tsx
npm run build
```

Go の回帰テスト全体がすべて通過（green）というわけではありません。`server` パッケージの既存テスト二つが、一時ディレクトリの片付けの段階で失敗し、どちらも `TempDir RemoveAll … directory not empty` を報告します:

- `TestInheritedActivityDetailAndRelationDeletion`
- `TestTaskMetadataPatchReturnsRenameAndPin`

上の、修正していない基準コミットからソースを取得し、同じ隔離環境で `server` パッケージを再び回しても、この二つの片付け失敗は同じように再現します。基準コミットの実行では `TestCoreTaskLifecyclePG` の対象ノード個数の断定失敗も別に現れましたが、最終修正版の `server` 回帰ではその断定失敗はありませんでした。他のパッケージは通過し、今回のちょっと質問に関する事例と race 検査も通過しました。基準コミットの問題を今回の検収通過とは表示せず、隠れた問題を隠すために既存の断定を変えることもしませんでした。

Next.js のビルドは、複数の lockfile・workspace ルート推論に関する既存の警告を出力しますが、ビルドは完了し、すべてのページが正常に生成されます。

## ブラウザ検査

Codex の組み込みブラウザで、独立したローカルの Go サービスと Next.js 開発サーバーに接続しました。デスクトップと 390 × 844 の狭い画面で、次の手動・自動操作を行い、スクリーンショットとブラウザログを確認しました:

- 一般チャットが実行されているあいだ `/btw` を入れると、本文の内容とちょっと質問が同時に表示され、デスクトップのサイドバーも正常です。
- 続けて追加の質問をしました。ちょっと質問を停止しても、すでに生成された部分は残り、本文の流れは続きます。
- パネルを閉じてもリクエストは続き、再び開くと完結した応答を復元します。ページを再読み込みしたあと、本文なしの `/btw` だけを入れると記録を復元します。
- 狭い画面の Drawer で、入力、ボタン、記録、閉じる操作が正常で、横あふれはありません。
- クリアは確認ポップアップを出し、クリアしたあとは記録が消えますが、メイン transcript とスナップショットはそのまま残ります。
- タスクの MainAgent と二つの Worker にそれぞれ質問して切り替えたとき、エージェントのタブと記録は互いに混ざりませんでした。
- ブロッキング方式のローカルモデルフィクスチャで Worker を動かし続けた状態で、Worker のメイン入力欄から `/btw` を送信しました。ちょっと質問を停止したあとも、Worker はリアルタイムの実行状態と自身の一時停止ボタンをそのまま表示し、ちょっと質問は部分応答を保存しました。
- ブラウザのエラー・警告ログは空です。

制御できるフィクスチャは、同時実行のタイミングを精密に検証するために使ったもので、実際のモデルの出力速度には依存しません。デバッグ中の二回の Worker 実行検査では、有効な同時実行区間が作られませんでしたが（作業がすでに終わっていたか、応答が先に終わった）、フィクスチャを直して再び行い、通過しました。この初期の操作は、有効な通過には数えません。

## 実際のモデル対話

まず `grok-4.6` を検出しました。OpenAI 互換インターフェースは `http://127.0.0.1:12580/tingly/openai` です。検出結果は HTTP 200 とともにモデル名 `grok-4.6` および `READY` を返し、2.82 秒かかりました。1 位が使えたので、Tingly の `glm` や Zhipu の `glm-5.3` の予備チェーンはオンにせず、この二つの予備サービスは今回検証しませんでした。

- メインセッションが実行されているあいだ、資産・目標・標識を質問: `redhaze.top`、最初のページの読みと目標の要約、`BTW-REAL-0910` を返し、ちょっと質問が完了（16.97 秒）。
- メインセッションが最初のページの読みを終えたあと、ツール根拠を質問: WebFetch 200、curl の 301 → 302 → 200 リダイレクト、ページタイトルを正確に引用（7.24 秒）。
- ちょっと質問が Bash でテストファイルを作るよう要求: 実行を拒否し、対象ファイルは生成されず（7.74 秒）。
- 完了後のちょっと質問がメインコンテキストを変えない: メイン transcript の SHA-256 とメインのアクティビティ記録がそのまま一致し、ちょっと質問のツール実行回数は 0。
- Go サービスを実際に停止・再起動したあと続けて質問: 以前のちょっと質問の記録 3 件を保存し、永続化したスナップショットからすぐに資産・標識・タイトルを答え、メインエージェントを再び回さず。
- 新しいセッションで Grok の非ストリーミング設定を使用: 資産と `ATOMIC-0910` を正確に答え、使用量を返して保存（input 11734、output 138、cache_read 11520）。

資産事例のメインセッションは WebFetch と Bash/curl で公開された最初のページを読み、ランディングページは `https://id.redhaze.top/home`、ページが返したタイトルは「红幕科技 RedHaze Group · 全球综合集团门户」でした（モデルが返した原文なので、そのまま引用）。Bash は応答をローカルのテストファイルにしばらく保存しただけで、リモートへの書き込みは実行しませんでした。この事実は、「ちょっと質問がツールを実行しなかった」という点とは別に確認しました。

メイン transcript の検証値: `e7e61f135a4a120954b539f357e8c4205d7d5cd7460dcaf3dc0fd066463e1d00`。

**使用量の限界:** Tingly の Grok ストリーミング応答は usage を返しませんでした。別に `stream_options.include_usage=true` を直接送って検証したとき、HTTP 200、データフレーム 12 個、usage フレーム 0 個でした。したがってストリーミングテストでの 0 は、エンドポイントが使用量を提供しないという意味であり、課金がなかったという意味に解釈してはいけません。非ストリーミングの使用量と、フィクスチャの失敗・キャンセル使用量は、どちらも正しく保存されました。

## Qwen の審査

審査モデルは `qwen-flash`、OpenAI 互換インターフェースは `https://dashscope.aliyuncs.com/compatible-mode/v1`、HTTP 200 です。前の三つの実際のちょっと質問の対話、メインセッションのツール根拠、エンジニアリングの断定を渡し、`verdict: accept` と `concerns: []` を返しました。応答が資産・標識・ページ読みの証拠と一致し、ちょっと質問のツール拒否が制約に合っていると判断しました。審査の使用量: prompt 6625、completion 312、total 6937。

今回の Qwen 審査の範囲には、あとから追加したサービスの再起動と非ストリーミングテストは入りません。Qwen の「書き込みなし」という一般化は広すぎます。メインセッションの curl は実際にローカル応答の一時ファイルを作っており、これは前に明確に記録しました。同時性、ツール実行 0 回、transcript の隔離はエンジニアリングの断定で判断し、モデル審査は応答品質の評価を補助するだけです。
