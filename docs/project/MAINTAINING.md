# 上流同期と翻訳ドリフトの防止（メンテナー案内）

> 英語版は [MAINTAINING.en.md](MAINTAINING.en.md) です。

この文書は、**メンテナー**が派生元リポジトリ `Autumn-27/artex`（2026-12 時点で GitHub 上に公開なし）の
変更に追いつきながら、日本語を既定とするローカライズを維持する手順です。貢献範囲、法的責任、
ローカライズ方針は [CONTRIBUTING.md](../../CONTRIBUTING.md) に、利用者向けの案内は [README.md](../../README.md) に
あります。この文書は、その方針を **実際にどう執行するか** に集中します。

ローカライズの中心目標は一文にまとまります。原作の **判断性能をそのまま保ち、利用者に見える
成果物の既定を日本語にする** ことです。韓国語カタログは削除しました。`LIMINWALL_LOCALE=ko` と
`NEXT_PUBLIC_LOCALE=ko` は日本語にフォールバックします。上流が更新されるたびにこの境界は崩れやすいので、下の手順と
検査で翻訳ドリフトを防ぎます。

---

## 1. ローカライズ構造の見取り図

このリポジトリは、`Autumn-27/artex`（2026-12 時点で GitHub 上に公開なし）と韓国語版（`jiwoochris/artex-ko`）の系譜から独立発展させた **Liminwall** の独立リポジトリです。履歴は Liminwall のクリーンな初回コミットから始まるため、上流 `main` の過去コミットは本リポジトリの Git 履歴には含まれていません。以下は、推論プロンプトと利用者向け文言の境界を保つための保守指針と、参照用に残している差分比較の基準です。

成果物は三系統に分かれます。

- **原文のまま置く資産**（下の 2 節）。翻訳すると性能や上流との対照が壊れます。
- **コードに固定した出力言語の指示。** `agent/prompt.go` の `langDirective()` が、各役割の system
  プロンプトの末尾に利用者向け出力の言語指示を足します。指示は常に日本語です。`LIMINWALL_LOCALE=ko` を
  指定しても日本語にフォールバックします。内部の中国語推論プロンプトは原文のままです。
- **利用者に見える文字列。** UI は `web/messages/ja.json` だけです
  （上流の中国語原文のカタログ `zh.json` は削除しました）。サーバの利用者向け文言は `locale.T` の日本語です。

---

## 2. 原文を保存する資産（翻訳禁止）

次の資産は翻訳せず、原文（中国語または英語）を維持します。上流の変更がこの資産に触れたら、
**翻訳せずそのまま反映** します。

- **エージェント内部の推論プロンプト（頭脳本文）。** `agent/promptcatalog.go` と DB シード
  `agent_prompts` にある行動指示の本文です。原文（中国語）でベンチマークされた動作を保つ必要が
  あるため、翻訳すると判断にドリフトが生じます。
- **表示とエージェント入力を兼ねる文字列。** 活動タイムラインに見え、同時にプランナー・レポーターの
  入力コンテキストへ戻る一部の文言（作業中断理由、横取り遮断メッセージ、トラフィック証拠ヘルパー
  など）は、一つのレコードが二つの用途を兼ねるため原文を保存します。案件ごとの判定根拠を書いた
  「頭脳境界の記録」（`work/DECISIONS-FOR-JIWOO.md`）は保守者の作業記録で、このリポジトリには
  含まれていません。リポジトリの中では、該当箇所のコードコメント（「頭脳境界」「F16」で検索できます）と
  下記の `locale/testdata/agent_text.golden` の目録が手がかりです。
  画面とエージェントの両方に返る **エラー** は、`locale.AgentError` / `locale.AgentErrorf` で原文と
  表示用の日本語を別に持たせ、HTTP の応答では `locale.Display(err)` を使います。`Error()`
  （エージェントが読む側）は原文のままです。#14 で扱ったエージェント向けの原文（#14 の残り）は
  `locale/testdata/agent_text.golden` に目録があり、目録にある原文を変えるとテストが落ちます。
  目録にない原文はテストで固定していないので、変えないよう注意してください。
  `AgentError` の引数を取り違えて、第 1 引数（エージェント側）にかなを書いたときもテストが落ちます。
  エラーではなく JSON の本文として両方に返る文言（証跡のバイナリ本文のプレースホルダ）は、
  エージェントに返す値を原文のまま保ち、HTTP の応答に載せる直前で表示用の値に差し替えます
  （`server/finding_traffic.go` の `displayEvidencePreview`）。
  エージェントに届かないエラー（`traffic/` の削除・退避・復旧・圧縮）は、原文を残さず直接日本語に
  してあります。エージェントの道具から呼ばれないことは `traffic/agentreach_test.go` が見張るので、
  呼び出し元を増やすときは、そのテストの一覧と一緒に、届く先を判断してください。
- **UI 文字列と帰属文書。** UI 文字列は日本語だけで、`web/messages/ja.json` に置きます。上流プロジェクトの帰属は [`NOTICE`](../../NOTICE) と [`LICENSE`](../../LICENSE) に保ちます。
- **コマンド、ペイロード、コード、URL、識別子、ログ原文。** 分析に必要な原本なので翻訳しません。
  Go のコードコメントは優先度が最も低く、上流との対照が終わるまで原文（中国語または既存の韓国語
  コメント）のままにすることがあります。識別子と API 名は変えません。

---

## 3. 上流追跡のベース

上流リモートが次のように設定されている必要があります。なければ追加します。

```bash
git remote add upstream https://github.com/Autumn-27/artex
git remote -v   # upstream が見えるか確認
```

現在、ローカライズが反映を終えた上流ベースコミットは次のとおりです。

- **ベース = `d003372`**（上流 `main`、2026-10-03、PR #189 `fix/sse-same-origin` のマージ）。

この値は「このコミットまでの上流変更は、すべてこのリポジトリに溶け込んでいる」という意味です。
上流の変更を新しく反映するたびに、このベースを 7 節の方法で更新します。

---

## 4. 上流の変更を取り込む手順

### 4.1 上流を取得し差分を確認する

```bash
git fetch upstream
git rev-list --count d003372..upstream/main        # 未反映の上流コミット数
git log --oneline d003372..upstream/main           # 未反映のコミット一覧
```

`git fetch` は上流のリモート追跡ブランチだけを更新するため、作業ツリーと `HEAD` には影響しません。
未反映コミットが 0 なら上流と同期しているので、追加の作業はありません。

### 4.2 変更ファイルを分類する

未反映コミットがどのファイルに触れたかを見て、2 節の保存資産と翻訳対象に分けます。

```bash
git log --name-status --oneline d003372..upstream/main
```

分類基準は次のとおりです。

- `agent/promptcatalog.go`、`agent_prompts` シード、および 2 節の表示兼入力文字列が変わったなら
  → **翻訳せずそのまま反映** します。
- Go バックエンドのロジック（`db/`、`llmrec/`、`server/` など）が変わったなら → ロジックはそのまま
  反映し、**新しく生じた利用者向け応答文言**（`writeErr` など）があれば `locale.T` に日本語を置きます。
- UI（`web/src/**`）が変わり **新しい画面文字列** が生じたなら → ハードコードせず、
  `web/messages/ja.json` にキーとして追加します。
- **検知ルールが固定した上流指標**（`enrich/enrich.go` のプローバー User-Agent、`selfupdate/` の
  自己更新 User-Agent、`guard/guard.go` の監査マーカー、`db/db.go` の破壊コマンド deny 一覧、
  `cmd/liminwall/main.go` の既定リッスン・記録プロキシポート）が変わったなら → `detections/` の
  Sigma・Suricata ルールと ATT&CK レイヤー、および `detections/indicators/liminwall_indicators.csv` の
  値も新しい値に合わせます。この指標は翻訳対象ではなく **検知の根拠** なので、上流が値を変えると
  ルールが静かに古くなります。5.4 の指標一致テストがこのずれを自動で捉えます。

### 4.3 反映する

機能単位でマージするか選んで反映したあと、4.2 で分けた新しい文字列を日本語へ訳します。
マージの過程で、利用者に見える場所へ原文が漏れたり
しやすいので、反映直後に必ず 5 節の検査を回します。

> **例（2026-10-05 時点の未反映コミット）。** `git fetch upstream` の結果、上流 `main` が
> `b55ceb1` まで進んでおり、ベース `d003372` に対してコミット 2 件（`86729b6` のモデルフォールバック
> 承認トークン計量機能と、マージコミット `b55ceb1`）が未反映です。このコミットは `db/llm_usage.go`、
> `llmrec/llmrec.go`、`server/intercept.go`、`server/server.go` などの Go ロジックと、
> `web/src/app/(main)/system/intercept/page.tsx`、`web/src/lib/api.ts`、`web/src/lib/mock/handler.ts`、
> `web/src/lib/types.ts` に触れます。したがってメンテナーは Go ロジックをそのまま反映し、intercept
> 設定ページに新しく生じた画面文字列だけを `ja.json` のキーとして抜き出して
> 翻訳します。（この 2 コミットは、この文書を書いた時点ではまだ反映していないため、ベースは
> `d003372` のままにします。）

---

## 5. 翻訳の対称とドリフト検査

上流の反映や翻訳作業のあと、下を確認します。

### 5.1 ja メッセージの検査

`ja.json` の値にハングルが残っていないことを、次のスクリプトが検査します。
画面の言語は日本語だけなので、比べる相手のカタログはありません。

```bash
python3 -I scripts/ci/check-i18n-parity.py
```

キー数は上流反映で増えてよいですが、`ja.json` にハングルが残ってはいけません。

### 5.2 頭脳資産の原文保存を確認する

頭脳本文は中国語原文を維持するため、下の検査で **漢字行数が 0 に落ちたら**、むしろ頭脳が誤って
翻訳され汚染された合図です。

```bash
python3 -c "import re; han=re.compile(r'[㐀-鿿]'); t=open('agent/promptcatalog.go').read(); print('promptcatalog.go CJK lines =', sum(1 for l in t.splitlines() if han.search(l)))"
```

基準（2026-10-05）: `promptcatalog.go CJK lines = 70`。この数が大きく減ったら、頭脳本文が翻訳されたか
確認します。

### 5.3 ビルド成果物に原文が漏れないか

既定の静的エクスポートは日本語です。プリレンダ HTML にハングルが見えたら、日本語訳の欠落です。

```bash
cd web && npm ci && NEXT_EXPORT=1 npm run build   # out/ を生成
cd .. && python3 -I scripts/ci/check-web-cjk.py      # 未指定は日本語ビルドのハングル検査
```

`NEXT_PUBLIC_LOCALE=ko` は廃止され、日本語ビルドと同じハングル検査になります。

### 5.4 検知指標が上流ソースとまだ一致するか

`detections/` のルールは、上流が実際に出す文字列（プローバー User-Agent、自己更新 User-Agent、
監査マーカー、破壊コマンド deny 一覧）に根拠を置きます。上流の再同期がこの値を変えると、翻訳検査は
すべて通るのに、配備したルールだけが静かにマッチを止めます。下のテストは各指標が上流ソースとルールの
両方にまだあるかを双方向に確認するので、再同期のあとに一緒に回します。

```bash
detections/tests/indicators/run.sh   # Docker で隔離実行。RESULT: PASS なら一致
```

失敗すると、どの指標がずれたかとその方向（上流ソースが変わったか、ルールが変わったか）を出力するので、
4.2 の最後の分類基準どおりルールとレイヤーを新しい値に合わせます。このテストはリポジトリ CI
（[`.github/workflows/detections.yml`](../../.github/workflows/detections.yml)）でも、ルールツリーか上の
上流ソースファイルが変わったプッシュと PR のたびに自動で回り、再同期のドリフトをマージゲートで捉えます。

新しい指標を追加しながら **新しい上流ソースファイルを固定した** なら（例: `cmd/liminwall/main.go` の
ポート指標を入れるとき）、そのファイルを必ず上のワークフローの `push`・`pull_request` の `paths`
フィルタにも追加します。漏らすと、そのソースだけを変えた PR は指標テストを発火させず、ドリフトが
マージゲートを静かに通過します。この同期自体も指標テストが自動で確認します（5 番目の検査
「CI triggers this test when any pinned source changes」）。テストが読むすべての非 `detections/`
ソースが両方の `paths` ブロックに列挙されていなければテストが失敗するため、ソース固定と CI 発火条件が
ずれたままマージされません。

### 5.5 検知テストツールのピンを上げるとき

検知テストは `sigma-cli`、SigmaHQ 検証プラグイン（`pySigma-validators-sigmahq`）、Suricata イメージを
固定バージョンで回します（各 `run.sh` の既定値。環境変数で上書きできます）。このピンを上げると、上流
ソースではなく **ツール側のドリフト** が生じることがあります。特に SigmaHQ 検証器は版を上げるたびに
新しい慣習検査を追加するため、`detections/tests/sigma_lint/run.sh` が新しい問題を赤く出すことが
あります。そのときはルールを新しい慣習に合わせるか、単独のルールセットに合わない慣習なら理由を書いて
[`detections/tests/sigma_lint/validators.yml`](../../detections/tests/sigma_lint/validators.yml) の除外一覧に
追加します。バックエンドプラグインがサポートを変えると、`sigma_backends` テストが同じ合図を出します。

---

## 6. ビルドとテストで仕上げの検証

反映と翻訳のあとは、[CONTRIBUTING.md の開発環境](../../CONTRIBUTING.md#開発環境) の手順でバックエンドと
フロントエンドを検証します。ローカルに Go がなければ Docker で同じように回せます。

```bash
docker run --rm -v "$PWD":/src -w /src \
  -v liminwall-gomod:/go/pkg/mod -v liminwall-gocache:/root/.cache/go-build \
  golang:1.26 sh -c 'pkgs=$(./scripts/ci/go-packages.sh) && go build $pkgs && go vet $pkgs && go test -count=1 $pkgs'
```

環境変数を付けない `go test` は日本語で動きます。`LIMINWALL_LOCALE=ko` を付けても日本語のままです。

利用者に見える文言を翻訳するときは、その文言を断言する回帰テスト（`*_localized_test.go`）を一緒に
置き、後から上流の変更が再び中国語を引き込んでもテストが捉えるようにします。`locale.T` を使うテストは
起動時のロケールに従います。翻訳の検証は必ず能力の高い（フロンティア級）モデルで行います。安価・小型の
モデルは出力が原文へ戻り得るため、翻訳が適用されたかをその出力だけで判断しないでください。

---

## 7. ベース更新の記録

上流の変更を反映し検証まで終えたなら、この文書 3 節の **ベースコミット値を新しい上流コミットへ更新** し、
その変更を同じコミットか続くコミットに含めます。こうしておくと、次のメンテナーが「どこまで反映されたか」を
この文書の一か所で確認できます。

コミットメッセージは [CONTRIBUTING.md のコミットメッセージ規則](../../CONTRIBUTING.md#コミットメッセージ) に
従います。たとえば上流同期のコミットは次のように書きます。

```
chore(upstream): 上流 d003372..b55ceb1 を反映（intercept トークン計量）+ 新規 UI 文字列を翻訳
```

---

## 8. 検討・検証の守則（よくある落とし穴）

上流反映、翻訳、文書の補強を点検するとき、メンテナーが繰り返し落ちる落とし穴を二つ書いておきます。
どちらも「検査方法自体が間違っていて、正常なものを壊れたと誤解する」場合なので、不要な差し戻しを
防ぐために守則として固定します。

### 8.1 リポジトリの CI 状態は、リポジトリを指定して確認する

ローカルの `git remote` に `origin`（Elysia20220909/liminwall）と上流 ARTEX 用の
`upstream`（Autumn-27/artex）が一緒に登録されています（3 節を参照）。この状態で `gh` コマンドに
リポジトリを指定しないと、`gh` が **上流リポジトリを既定に選び**、こちらのワークフローがない上流の
実行結果を見せます。すると上流 CI が緑なのを見て **こちらの CI が通過したと誤解** したり、こちらの
ワークフロー（`ci.yml`、`ci-go.yml`、`ci-web.yml`、`detections.yml`、`runner-isolation.yml`）を「HTTP 404 … not found」と誤って判断したりします。

そのため CI を確認するときは、常にリポジトリを明示します。

```bash
gh run list -R Elysia20220909/liminwall --workflow ci.yml --limit 5
gh run list -R Elysia20220909/liminwall --workflow ci-go.yml --limit 5
gh run list -R Elysia20220909/liminwall --workflow ci-web.yml --limit 5
gh run list -R Elysia20220909/liminwall --workflow detections.yml --limit 5
gh run list -R Elysia20220909/liminwall --workflow runner-isolation.yml --limit 5
```

`ci.yml` は PR と `main` への push のたびに動き、文書のリンクの検査と `scripts/`・`lab/` の道具のテスト（#115）を、`docs-and-scripts` の 1 つのジョブで行います。
`ci-go.yml`（`go` ジョブ）は文書・`lab/`・`detections/`・`skills/`・`web/` だけの変更では動かず、`ci-web.yml`（`web` ジョブ）は PR では `web/` を変えたときだけ動きます。
`runner-isolation.yml`（RFC 0004 のランナーの隔離を Docker で確かめる）は、関係するファイルを変えた PR で、ドラフトでない PR を開いたときか Ready for review にしたときに 1 回だけ動きます。ラベル `run-isolation` を付けるか、手動で実行すると、もう一度動きます。
対象のファイルは、各ワークフローの `paths` にあります。PR にこれらのワークフローの実行が 1 件もなくても、失敗ではありません。
各ジョブの中身は、[CONTRIBUTING.md の「CI が動かす検査」](../../CONTRIBUTING.md#ci-が動かす検査)にあります。

一度設定すれば `-R` を省略してもこちらのリポジトリを既定にできます。ただしこの設定は **ローカルの gh
設定** でありリポジトリにコミットされないため、新しいマシンや新しいチェックアウトでは再び指定する
必要があります。

```bash
gh repo set-default Elysia20220909/liminwall
gh repo set-default --view   # Elysia20220909/liminwall が見えるか確認
```

### 8.2 文書の外部リンクは、ブラウザのように GET で確認する

防御ガイド（[`docs/security/defense.md`](../security/defense.md)、[`defense-en.md`](../security/defense-en.md)）の
7 節は、日本の公式窓口（ipa.go.jp、jpcert.or.jp、jvn.jp、ppc.go.jp と、法令・総務省・警察庁・金融庁の案内）への
リンクを載せます。このリンクが生きているかを確認するとき、`curl -I`（HEAD リクエスト）や既定の User-Agent だけで
確認すると、サイトによっては **生きているリンクを壊れたものと誤解** します。公開サイトのなかには、HEAD を拒むもの、
既定の `curl` User-Agent を拒むもの、別のアドレスへリダイレクトするものがあります。ここは、今の窓口がそう振る舞う、
とは書きません。

したがってリンク確認は、**ブラウザ User-Agent で、GET で、リダイレクトを追いながら** 行います。

```bash
UA='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36'
for u in \
  https://www.ipa.go.jp/security/ \
  https://www.jpcert.or.jp/ \
  https://jvn.jp/ \
  https://www.ppc.go.jp/
do
  curl -sS -L -A "$UA" -o /dev/null -w "$u -> %{http_code} %{url_effective}\n" "$u"
done
```

最終ステータスコードが 200 なら、その時点ではリンクは有効です。ステータスコードが 400・403 なら、リンクが壊れたのでは
なく **確認方法がサーバのアクセスポリシーに阻まれた** のではないかと先に疑い、HEAD、既定 UA、
リダイレクト未追跡のような要因を一つずつ外して再確認します。この例のホストについて、特定の日付の結果は書きません。

この手動手順は `scripts/ci/check-external-links.py` がそのまま自動化します。追跡されるすべての `.md` から、
コードフェンスとインラインコードの外の外部リンクを集め（予約・プレースホルダホストは除外）、上のように
ブラウザ UA・GET・リダイレクト追跡で状態を確認し、ネットワークエラー・5xx・429 は再試行して一時的な
ちらつきと本当の障害を分けます。結果は四つに分かれます。OK（2xx・3xx）、RESTRICTED（401・403・405・429。
ホストは生きており確認方法だけが阻まれた）、ALLOWED（`scripts/ci/external-links-allowlist.txt` に書いた、
直せない上流継承の死んだリンク）、DOWN（404・410・5xx・接続エラー。壊れている可能性が高い）。

- ネットワークなしで点検対象だけを先に見る: `python3 -I scripts/ci/check-external-links.py --list`
- リリース・定期点検（新しく壊れたリンクがあれば異常終了）: `python3 -I scripts/ci/check-external-links.py --strict`

外部リンクの生存は flaky なので **マージゲートには入れません**。リリースの前と定期点検で
手動で `--strict` を回し、allowlist にない DOWN が新しく生じていないかを確かめます。修復できない既知の外部リンク（存在しなくなった外部アカウントなど）がある場合は、allowlist に理由と一緒に書き、strict 点検から外します。

---

## 9. リリース発行パイプライン

バージョンタグ（`v*`）を push すると [`.github/workflows/release.yml`](../../.github/workflows/release.yml) が、
画面のワンクリックアップデート（手動適用）が受け取る zip・SBOM・`SHA256SUMS` とビルド来歴証明を、このリポジトリ
[Elysia20220909/liminwall](https://github.com/Elysia20220909/liminwall) の**下書き** GitHub Release として作成します。
自己更新（`selfupdate.Repo`）が参照するのはこのリポジトリ（`Elysia20220909/liminwall`）のみです。
管理者が手元でオフライン署名（`scripts/release/sign-release.sh`）を付与して初めて公開されます（[RFC 0010](../rfcs/0010-supply-chain.md)）。

### 9.1 リリースの切り方

署名付きタグ（`git tag -s`、`v` で始まる安定版タグ）を push するとワークフローが発火し、`release` ジョブは GitHub 環境 `production` での所有者承認を待ったうえで実行されます（`.github/release-signers` の OpenSSH 公開鍵または `.github/release-signers.asc` の OpenPGP 公開鍵を登録すると未署名タグは自動拒否され、タグ Ruleset `protect-release-tags-create` により `v*` タグの作成は管理者のみに制限されています）。

```bash
git tag -s v0.3.15 -m "release v0.3.15"
git push origin v0.3.15
```

### 9.2 パイプラインがすること

ワークフローは一つのジョブで [`scripts/release/build.sh --release`](../../scripts/release/build.sh) を実行します。スクリプトがフロントエンドを
静的に書き出して埋め込み、次の対象をクロスコンパイルして zip にします。

- linux/amd64
- linux/arm64
- darwin/amd64
- darwin/arm64
- windows/amd64

ファイル名は `liminwall-<バージョン>-<os>-<arch>.zip` です。バージョンから先頭の `v` を除きます
（タグ `v1.2.3` なら `liminwall-1.2.3-linux-amd64.zip`）。`selfupdate.AssetName` が同じ規則で探します。
続けて `dist/SHA256SUMS` を作り、各 zip を `sha256sum` 形式（64 桁の16進数、空白、ファイル名）で列挙します。
linux/amd64 バイナリには `liminwall -h` のスモークテストを回します。

最後に、**下書き**の GitHub Release をこのリポジトリに作り、すべての zip・`sbom-go.json`・`sbom-web.cdx.json` と `SHA256SUMS` を添付します。
管理者が手元で `scripts/release/sign-release.sh` を実行すると、署名（`SHA256SUMS.sig` / `SHA256SUMS.mldsa87.sig`）が付いて公開されます
（[手順](../guides/release.md#バイナリーのリリースと署名)）。画面のワンクリックアップデートは
`GET /repos/Elysia20220909/liminwall/releases/latest` を見るため、下書きやプリリリースだけだと
「まだ正式なリリースがありません」になります。リポジトリが非公開のあいだも同じです。
署名を検証できないリリースと、チェックサムに載っていない zip は、インストールを拒否します。

Docker イメージはこのワークフローでは発行しません。自己更新が使うのは上記の Release 資産です。

### 9.3 ビルド前提がリポジトリ構造と合うか

パイプラインは [`scripts/release/build.sh`](../../scripts/release/build.sh) の次の前提の上で動きます。

- **フロントエンドの埋め込み。** `scripts/release/build.sh --release` はフロントエンドを静的書き出しし、
  `internal/core/server/webui/dist` へ同期します。`internal/core/server/webui_embed.go` の `//go:embed all:webui/dist` が
  その場所をバイナリに埋め込みます。すでに書き出し済みの成果物を再利用するときは
  `LIMINWALL_SKIP_FRONTEND=1` で同じスクリプトを呼べます。
- **バイナリとパッケージのパス。** `scripts/release/build.sh --target <os>/<arch>` は `dist/liminwall-<os>-<arch>/liminwall`
  バイナリと `dist/` 下の zip パッケージを作ります。zip にはバイナリと一緒に起動スクリプト（Linux・
  macOS は `start.sh`、Windows は `start.bat`）、`skills/`、`config.example.json`、`README.md` が
  入ります。zip の名前は `liminwall-<バージョン>-<os>-<arch>.zip` で、`SHA256SUMS` の行もこのファイル名です。

### 9.4 Docker イメージは自己更新の対象外

`docker-compose.yml` は、既定ではイメージを指しません（`LIMINWALL_IMAGE` に名前をダイジェスト付きで指定したときだけ
取得します）。上流由来の `autumn27/artex` は第三者が配るもので、既定では取得しません。このフォークをどの名前空間で
イメージ発行するかは未決定であり、リリースワークフローはイメージを push しません。画面のワンクリック
アップデートは Docker Hub ではなく、上の GitHub Release 資産だけを使います。

### 9.5 タグなしでローカルに先に検証する

公開リリースを切らずにパイプラインの前提だけを確認するには、リリースビルドをローカルで再現します。
ローカルに Go がなければ Docker で同じように回せます。既定の静的エクスポートは日本語です。

```bash
# 1) フロントエンドの静的エクスポート（release.yml が scripts/release/build.sh の中で行うのと同じ段階）
cd web && npm ci --ignore-scripts && npm run build:static && cd ..
# 2) 埋め込み先へ配置する（release.yml は scripts/release/build.sh が同じ同期を行う）
rm -rf internal/core/server/webui/dist && mkdir -p internal/core/server/webui/dist && cp -a web/out/. internal/core/server/webui/dist/
# 3) 一つの対象だけ、リリースと同じくパッケージ化してビルドする
docker run --rm -v "$PWD":/app -w /app \
  -e LIMINWALL_SKIP_FRONTEND=1 -e LIMINWALL_SKIP_NPM_CI=1 \
  -e LIMINWALL_COMPRESS=0 -e LIMINWALL_PACKAGE=1 -e LIMINWALL_PACKAGE_DIR=dist \
  -e LIMINWALL_BUILD_VERSION=v0.0.0-local \
  golang:1.26 bash -c 'apt-get update && apt-get install -y zip && ./scripts/release/build.sh --target linux/amd64'
# 4) 成果物の確認: dist/liminwall-linux-amd64/liminwall · dist/*.zip · dist/SHA256SUMS
```

`dist/liminwall-linux-amd64/liminwall` は静的リンクされた ELF であり、`-h` を渡すと使い方を出力したあと
終了コード 0 で終わります。これがリリースワークフローのスモークテストが確認する動作です。ビルド成果物
（`dist/`、`internal/core/server/webui/dist/`）はリポジトリにコミットしません（`.gitignore` で除外されます）。
