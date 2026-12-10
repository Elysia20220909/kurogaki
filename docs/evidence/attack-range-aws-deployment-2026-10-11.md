
# AWS Attack Range の手動運用構築記録

2026-10-11 KST に、利用者が依頼した 1 週間の手動運用構成で、AWS 資源を作成しました。既存のローカル CLI 認証を使い、自動終了用の IAM ロール・Lambda・Scheduler はインストールしていません。公開鍵だけを AWS に登録し、秘密鍵・パスワード・Terraform の状態は、Git から除外したフォルダに保管しました。

| 確認 | 実際の結果 |
| --- | --- |
| リージョンと運用方式 | Seoul `ap-northeast-2`。1 週間後に利用者が直接片付ける |
| 準備と計画 | Terraform `1.14.4`、プロバイダー `6.68.0`、VPC モジュール `6.7.3`。init・validate・plan・構造検査が通過 |
| 適用 | ハッシュで確認した同一の saved plan。apply の終了コード 0 |
| EC2 の照会 | Router `t3.small`、Splunk `t3.xlarge`、Windows `t3.medium` が各 1 台 `running`。合計 8 vCPU |
| EBS の照会 | ルートディスク 3 個、合計 150 GiB。すべて暗号化 |
| ネットワークの照会 | NAT Gateway 1 個が `available`、割り当て EIP 1 個。Router にだけ別のパブリック IP |
| 所有者と終了目標のタグ | EC2・EBS・NAT・EIP で、今回のセッション、計画した終了時刻、プロジェクトと一致 |
| Router SSH | 専用キーで接続し、Linux カーネルを確認 |
| 自動終了 | 未インストール。期限タグは、予約した終了を実行しない |

先の [認証と基本計画の検証](attack-range-aws-plan-2026-10-10.md) では、資源を作成していません。その後、手動運用の依頼に従い、Windows を 4 GiB に減らした新しいセッションを準備・検討して適用しました。EC2 クォータの照会権限はありませんが、実際の 8 vCPU の実行を確認しました。これは、追加サーバを作る余裕や、サービス全体の権限を証明しません。

同じ公開価格表を基準にした基本額は、1 日 `$9.4176`、7 日 `$65.9232` です。税・転送・NAT の処理量・T3 の CPU 超過クレジット・有料ライセンス・LLM の費用を含めた請求額の上限ではありません。計算と出所は [AWS 運用の準備案](../lab/attack-range-aws-plan.md) にあります。

## 実際のホストインストールとログ転送

2026-10-11 00:27 KST に、公式ロールのインストールと、別の検証を終えました。インストールと最終検証の Ansible の終了コードはそれぞれ 0 であり、二つのホストの最終検証で `failed=0`、`unreachable=0` を確認しました。

| 確認 | 実際の結果 |
| --- | --- |
| Splunk・Guacamole | ウェブは HTTP 200。Guacamole の新しい `admin` アカウントの認証と接続一覧の照会が成功。Windows RDP 接続 1 件 |
| Windows サービス | Sysmon・SplunkForwarder・WinRM が実行中。転送先は `10.0.2.10:9997` |
| Sysmon | インストール版 `15.22`、Authenticode `Valid`、Microsoft の発行者を確認。インストールファイルの SHA256 は非公開で保管 |
| Windows 監査 | プロセス作成の監査とコマンドライン記録を有効化 |
| PowerShell | script block と invocation logging を有効化 |
| Atomic Red Team | manifest の検査、絶対パスでの import、`Invoke-AtomicTest` 関数の準備が成功。モジュール版 `2.1.0` |
| 最終 endpoint 検査 | 15 個の条件がすべて真。失敗した条件はなし |

無害な `cmd.exe /d /c "whoami & rem AEGIS_VERIFY_<固有値>"` を、実際の Windows で実行しました。検索は、実行ごとに新しい marker、認証した実際のホスト名、今回の検証開始の 10 秒前から各検索の実行時刻までの UTC 範囲を要求します。以前の実行のログを代わりに集計しません。Splunk の `index=win` で、同じ marker と `whoami` を含むイベントを種類ごとに別に要求し、次を確認しました。

| 原本ログ | Event ID | 実際の収集件数 |
| --- | ---: | ---: |
| Sysmon Operational | 1 | 2 |
| Windows Security | 4688 | 1 |
| PowerShell Operational | 4104 | 1 |

この 4 件は、**実際のコマンドのログ収集と相関の根拠**です。攻撃の成功、アラートの発火、検知精度、AegisLoop のクラウド Splunk 検索接続を検証した結果ではありません。公式の Windows ロールは Microsoft Defender の機能を削除しており、現在のホストでも `Installed=false` です。Defender・EDR の検知結果は主張しません。

## 再現の範囲と非公開の運用資料

公式 Attack Range のソースは `fc9b9e719d8835da0bbb5c20d46c52a9778d64e2` を維持しました。ロールは、次のコミットのキャッシュから非公開フォルダへコピーし、原本とキャッシュは変更していません。

- Splunk: `f1bf753a9bb24a9a752c19756a00e7e43662bcce`
- Guacamole: `af0b971a5c69e5d471aa1f3dc70770634dc85b7c`
- Windows: `b5d08da3a30dc1c7a185b163c828b20369382faf`

非公開の実行版では、接続待ちのあと Windows facts を収集し、Linux cloud-init の完了を待ち、Sysmon・UF のインストール前に署名を検査し、MSI パスワードのログを隠し、4688 のコマンドライン監査レジストリ名を補正しました。Atomic モジュールは、公式のインストールパスが一般のモジュール検索パスの外にあるため、単純な一覧照会を、ファイル・manifest・実際の import・関数準備の検査に直しました。インストール中、Windows 10/11 専用の Defender 条件が Server で Ansible の厳密な boolean 検査にかかり、一度無視されましたが、次の Server 専用の削除作業と、インストール全体は完了しました。

ロールのコミット固定と、実行ファイルの署名検証は別です。外部の Sysmon・Atomic のダウンロード全体を、コミットや公開の期待ハッシュで固定したわけではなく、SHA の記録は、使ったファイルの識別根拠です。

接続の案内、新しいパスワード、SSH キー、固有の marker、原本の検証 JSON、状態のバックアップは、Git から除外したフォルダに保管しました。ローカルの SSH トンネルで Splunk・Guacamole・Windows にアクセスし、追加の公開管理ポートは開いていません。非公開の片付け実行ファイルは、そのセッションの Terraform destroy のあと、EC2・EBS・NAT・EIP の残存を再び照会するよう準備しました。**実際の削除はまだ実行しておらず**、利用者の依頼どおり環境を維持します。
