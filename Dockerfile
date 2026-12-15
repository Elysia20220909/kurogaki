# syntax=docker/dockerfile:1
#
# 実行専用イメージ（イメージの中ではコンパイルしない）: 常用ツールだけを入れ、**あらかじめコンパイルした Linux 単一バイナリ**を置く。
# バイナリは上流では CI がクロスコンパイルし（純 Go、QEMU なし）、目標アーキテクチャごとに
# ビルドコンテキストの dist/<TARGETARCH>/liminwall に置く。こうすると、複数アーキテクチャのビルドで arm64 は apt 層だけを
# エミュレーションすればよく、Next/Go のコンパイルはもうエミュレーションしないので、かなり速い。
#
# ローカルでイメージを手でビルドするときは、先にバイナリを自分で用意する:
#   cd web && npm run build:static && cd ..
#   mkdir -p internal/core/server/webui && cp -r web/out internal/core/server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/liminwall ./cmd/liminwall
#   docker build -t liminwall:local .
#
# このリポジトリのワークフローは、このイメージをビルドしない（上流の経路を残した参考用）。
# 普段使うのは deploy/docker/Dockerfile.local で、そちらは root で動かさない。ここは root のままである:
# JWT キーを /app に作るので、/app に書けないユーザーへ切り替えると起動できない。
FROM node:25-bookworm-slim@sha256:81db02c4b671288a03915da9534dbd54f96d0e7c24d80ccc54f5b36b2e684370
ARG TARGETARCH
# 常用ツール: ripgrep / curl / vim に加え、recon でよく使うツール一式（必要に応じて追加・削除）。
# Node は土台のイメージのものを使う（deploy/docker/Dockerfile.local と同じ）。ダウンロードしたスクリプトを
# シェルへ流し込む入れ方（NodeSource の setup スクリプト）はしない。
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates python3 python3-pip python3-venv ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && rm -rf /var/lib/apt/lists/*
# Playwright MCP と CLI をグローバルにあらかじめ入れる（実行時に npx でネットワークからダウンロードしないため）。
# @playwright/mcp: browser MCP は `npx @playwright/mcp` ですぐ実行する（グローバル導入済み。-y/@latest は不要）。
# @playwright/cli: playwright-cli を提供し、導入後に --help で実行できるかを確認する。
# 次に playwright（ブラウザ管理を提供）を入れ、--with-deps で chromium とそのシステム依存をあらかじめ置く。
# こうすると、コンテナ内の MCP/CLI は初回起動ですぐ使え、ブラウザをネットワークから取得しない。
# playwright は、@playwright/mcp と @playwright/cli が依存する版に固定する。Playwright は、自分の版で決まった
# 場所（chromium-<リビジョン>）からブラウザーを探すので、版が違うと、ここで入れた Chromium を見つけられない（#211）。
# 版がずれたら、ビルドを止める（deploy/docker/Dockerfile.local と同じ）。
# ブラウザー MCP は、引数で決めなければ Chrome（/opt/google/chrome）を探すが、イメージには入れない。
# 登録の行（internal/core/db/db.go の browser）の引数を変えずに、イメージの Chromium を使わせる。引数の --browser が優先される。
ENV PLAYWRIGHT_MCP_BROWSER=chromium
RUN npm install -g @playwright/mcp@0.0.83 @playwright/cli@0.1.22 playwright@1.64.0-alpha-1790635538000 \
    && node -e 'const root = process.argv[1], ver = (p) => require(root + "/" + p + "/package.json").version, want = ver("playwright"); for (const p of ["@playwright/mcp", "@playwright/cli"]) { const got = ver(p + "/node_modules/playwright-core"); if (got !== want) throw new Error(p + " の playwright-core（" + got + "）と playwright（" + want + "）の版が違う"); }' "$(npm root -g)" \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# あらかじめコンパイルした、そのアーキテクチャのバイナリ（dist/amd64/liminwall または dist/arm64/liminwall）
COPY dist/${TARGETARCH}/liminwall /app/liminwall
# 監視付き起動スクリプト: プロセス終了後、終了コードに応じて再起動するかを決め、画面のワンクリック更新がこのスクリプトで置き換えを完了する。
# このスクリプトは同時に SIGTERM を liminwall へ渡す: docker stop は信号を PID 1 にだけ送るので、
# 渡さなければ liminwall は信号を受け取れず、穏やかに終了できず、10 秒後に SIGKILL で強制終了される。
COPY start.sh /app/start.sh
RUN chmod +x /app/liminwall /app/start.sh
COPY skills/ /app/skills/
# data/（タスクの作業ファイルなど）の永続化ポイント。jwt.key はここには置かない。
# jwt.key は /app/jwt.key か、LIMINWALL_KEY_DIR のフォルダーに置く。コンテナを作り直しても残すには、
# LIMINWALL_KEY_DIR に永続するボリュームを指定する（docker-compose.yml の liminwall-keys。RFC 0006）。
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
