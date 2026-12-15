日本語 · [English](README.en.md)

# Liminwall ATT&CK カバレッジ

> このリポジトリの正本は日本語です。`LIMINWALL_LOCALE=ko` と `NEXT_PUBLIC_LOCALE=ko` は廃止され、日本語になります。

このリポジトリの検知ルールがタグする [MITRE ATT&CK](https://attack.mitre.org/)（Enterprise）のテクニックを、
Navigator レイヤーに整理したものです。[Sigma ルール](../sigma/) の `attack.*` タグから手で作り、
すべてのテクニックは、指標がこのリポジトリのソースで確認した文字列または行動であるルールに根拠を置きます。推定で入れた
項目はなく、[一貫性テスト](../tests/attack/run.sh) がレイヤーとルールが互いにずれないように保ちます。

- **`liminwall_navigator_layer.json`**: ATT&CK Navigator v4.5 形式のレイヤーです。

## スコアの意味

ここでのカバレッジは「このリポジトリが、このテクニックをタグする検知を提供する」という意味であり、「このテクニックが完全に
覆われる」という意味ではありません。スコアは検知の強さを、あえて正直に付けています。

- **100: Liminwall 固有のシグネチャまたは行動。** Liminwall にだけある静的指標（`liminwall-enrich/1.0`・
  `liminwall-selfupdate` User-Agent、ガードの監査マーカー）か、その上に立てた行動ルール（エンリッチメントの速度・ファンアウト、
  ガード遮断の束）です。
- **50–65: 一般的なハンティングの手がかり。** Liminwall ガードの拒否一覧を反映した、破壊的コマンドのハンティングです。同じコマンドは
  正当な管理者も実行するため、良性（benign）の活動でも発火します。ヒットは手がかりとして扱い、断定の
  根拠にしないでください。65 は、相関ルールがそのコマンドを Liminwall のガードマーカーと組み合わせて特異度を上げた
  場合を指します。

## 扱うテクニック

六つのタクティクにまたがる八つのテクニックです。各テクニックは、それをタグするルールに対応します。

- **偵察（Reconnaissance）: T1595 (Active Scanning), T1592 (Gather Victim Host Information)。**
  [`sigma/liminwall_enrich_user_agent.yml`](../sigma/liminwall_enrich_user_agent.yml)、
  [`sigma/correlation/liminwall_enrich_scan_velocity.yml`](../sigma/correlation/liminwall_enrich_scan_velocity.yml)、
  [`sigma/correlation/liminwall_enrich_fanout.yml`](../sigma/correlation/liminwall_enrich_fanout.yml)、そして
  [Suricata ルール](../suricata/liminwall.rules)（sid 1000001 / 1000002）です。
- **コマンド＆コントロール（Command and Control）: T1105 (Ingress Tool Transfer)。**
  [`sigma/liminwall_selfupdate_egress.yml`](../sigma/liminwall_selfupdate_egress.yml) です。
- **実行（Execution）: T1059 (Command and Scripting Interpreter)。**
  [`sigma/liminwall_guard_audit_framing.yml`](../sigma/liminwall_guard_audit_framing.yml)、
  [`sigma/correlation/liminwall_guard_block_burst.yml`](../sigma/correlation/liminwall_guard_block_burst.yml)、
  [`sigma/correlation/liminwall_guard_marker_then_destructive.yml`](../sigma/correlation/liminwall_guard_marker_then_destructive.yml) です。
- **インパクト（Impact）: T1485 (Data Destruction), T1561.002 (Disk Wipe: Disk Structure Wipe), T1489 (Service Stop)。**
  [`sigma/destructive_command_hunting.yml`](../sigma/destructive_command_hunting.yml) であり、T1485 は
  [`sigma/correlation/liminwall_guard_marker_then_destructive.yml`](../sigma/correlation/liminwall_guard_marker_then_destructive.yml) でも補強されます。
- **資格情報アクセス・収集（Credential Access / Collection）: T1557 (Adversary-in-the-Middle)。**
  [`sigma/liminwall_recording_proxy_ca.yml`](../sigma/liminwall_recording_proxy_ca.yml) であり、ワーカーツールのトラフィックを
  復号して記録するために Liminwall 組み込みのトラフィック記録器（`traffic/traffic.go`）が入れる MITM ルート CA のアーティファクトを
  狙った、ホスト・フォレンジックのハンティングの手がかりです。

## 使い方

1. [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) を開きます。
2. **Open Existing Layer → Upload from local** を選び、`liminwall_navigator_layer.json` を選択します
   （またはこのリポジトリの raw ファイル URL を指します）。
3. 点数を付けたテクニックが検知の強さに応じて色で区別されて現れ、各テクニックには根拠となったルールファイルと
   防御ガイドの節を書いたコメントが付いています。

## 範囲と正直さ

- **カバレッジは完全性ではありません。** ここで点数を受けたテクニックは、ルールがそれをタグするという意味であり、その
  テクニックのすべての変形を検知するという意味ではありません。ネットワーク上で Liminwall 固有の User-Agent として捉えられる信号は、
  偵察段階のエンリッチメントプローバ（`liminwall-enrich/1.0`）と攻撃段階の norma SDK WebFetch（`norma/0.4`）の二つだけで、
  それ以外の攻撃トラフィックはツール既定の指紋に従います。長く残る検知は行動ベースです
  （防御ガイド [defense.md](../../docs/security/defense.md)（日本語）・[defense-en.md](../../docs/security/defense-en.md)（英語）。第1〜2節・第4.1〜4.2節を参照）。純粋なウェブ多段階の事例は、今も
  環境ごとの基本ルールが必要です。
- **静的な指標は変えられます。** 運用者が User-Agent を別の値に設定できるため、タグされた
  指標がないからといって安全だという意味ではありません。ルールファイルにも同じ注意を書いてあります。

## 検証と貢献

[一貫性テスト](../tests/attack/run.sh) を回してください。Docker さえあればよく、レイヤーが点数を付けた
テクニックとタクティクがルールの `attack.*` タグと正確に同じか、そしてすべてのテクニックが実在するルールファイルに
根拠を置くかをアサートします。

```sh
detections/tests/attack/run.sh
```

ルールを追加したりタグを付け直したりしたら、このレイヤーも合わせて更新してください。ルールのテクニックがレイヤーにないか、
レイヤーのテクニックがルールになければ、テストが失敗します。[`../README.md`](../README.md) と
[`../../CONTRIBUTING.md`](../../CONTRIBUTING.md) を参照してください。
