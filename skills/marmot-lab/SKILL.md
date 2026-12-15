---
name: marmot-lab
description: 練習用の標的の仮想マシンを、Marmot（mactl）で作る・確かめる・消すときに、このスキルを呼び出します。
---

# Marmot Lab（練習用の標的を作る）

[Marmot](https://github.com/takara9/marmot) は、手元の Linux サーバーに仮想マシンを作る基盤です。このスキルは、**自分で管理している Marmot** の上に、試すための仮想マシンを作り、終わったら消す手順だけを扱います。

コマンドは Marmot v0.39.0 の文書をもとにしています。版が違う場合は、先に `mactl version` と `mactl --help` で確かめてください。

---

## 境界と禁止事項（Agent 必読）

| 範囲 | 許可 | 禁止 |
|---|---|---|
| **扱う仮想マシン** | このタスクで作った、名前が `liminwall-lab-` で始まるもの | ほかの名前の仮想マシン、Marmot のホスト自体 |
| **操作** | サーバーの作成・一覧・詳細・削除 | ユーザー・ロール・API キーの操作（`mactl user ...`、`mactl passwd`、`mactl login`）、ネットワーク・ボリューム・イメージ・Kubernetes の作成や削除 |
| **認証** | すでにログイン済みの状態を使う | パスワードを聞くこと、推測すること、`~/.marmot-token` を読むこと・書き出すこと |
| **攻撃の相手** | タスクの許可ルールに入っている仮想マシン | 許可ルールに入っていないアドレス（同じネットワークのほかの機器を含む） |

- `mactl` が入っていない、またはログインしていない場合は、**そこで止まり、利用者に準備を頼みます**。自分で導入やログインをしません。
- 削除は元に戻せません。消す前に、名前の一覧を示して確かめます。

---

## 1. 準備（利用者が行う）

エージェントは、この節の作業をしません。

1. Marmot のサーバー（Ubuntu 24.04）と `mactl` を用意する。
2. **liminwall 用に、権限の小さい Marmot のユーザーを別に作り、そのユーザーでログインしておく。** エージェントは、ログインしている人と同じ権限で `mactl` を動かします。管理者（Administrator）のままだと、すべての仮想マシンを消せます。
3. Marmot の権限は「サーバーを作れる・消せる」という種類ごとの指定で、「自分が作った分だけ」には絞れません。そのため、名前の決まり（`liminwall-lab-`）で区別します。大事な仮想マシンがある Marmot とは、分けて使うことを勧めます。
4. liminwall の承認ルールで、`mactl del` と `mactl delete` を「確認（ask）」にしておく。
5. 標的のアドレスを、タスクの**許可ルール**に入れる。許可ルールは人が画面で決めるもので、エージェントからは変えられません。

---

## 2. 状態を確かめる

```bash
mactl version        # Server と Client の両方が出れば、つながっている
mactl whoami         # ユーザーとロール。Administrator なら、利用者に知らせて止まる
mactl get server     # いまある仮想マシン
```

---

## 3. 標的を作る

名前は `liminwall-lab-<用途>` にします。SSH の鍵は、この標的のためだけに作ります。

```bash
ssh-keygen -t ed25519 -f ./liminwall-lab-key -C "liminwall lab" -N ""

cat > liminwall-lab-web.yaml <<EOF
apiVersion: v1
kind: Server
metadata:
    name: liminwall-lab-web
    comment: liminwall の練習用の標的
spec:
    cpu: 1
    memory: 1024
    mmImage: ubuntu24.04
    auth:
        publicKey: "$(cat ./liminwall-lab-key.pub)"
        users:
         - ubuntu
    networkInterface:
        - networkname: host-bridge
EOF

mactl create -f liminwall-lab-web.yaml
mactl get server                      # STATUS が RUNNING になり、IP-ADDRESS が出るまで待つ
```

- 初回は OS のイメージを取得するので、時間がかかることがあります。
- `host-bridge` は、Marmot のホストと同じネットワークにつながります。**同じネットワークのほかの機器にも届く**ので、試す相手は、作った仮想マシンのアドレスだけにします。
- 作ったばかりの仮想マシンは、ただの Ubuntu です。試したいソフトウェアは、ログインして入れます。

```bash
mactl ssh ubuntu@liminwall-lab-web -- -i liminwall-lab-key
```

---

## 4. 試す前に

1. `mactl get server` で、標的のアドレスを確かめる。
2. そのアドレスが、タスクの許可ルールに入っていることを確かめる。入っていなければ、利用者に頼む。
3. 資産として登録してから、試す。

---

## 5. 片づける

```bash
mactl get server                         # 消す対象の名前を確かめる
mactl delete server liminwall-lab-web        # 複数なら liminwall-lab-web,liminwall-lab-db のようにカンマで区切る
mactl get server                         # 消えたことを確かめる
rm -f ./liminwall-lab-key ./liminwall-lab-key.pub ./liminwall-lab-web.yaml
```

- 消すのは、このタスクで作った `liminwall-lab-` の仮想マシンだけです。
- 消せなかったものは、名前を利用者に伝えます。残ったままにしません。
