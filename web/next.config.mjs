import createNextIntlPlugin from "next-intl/plugin";

import { fileURLToPath } from "node:url";

// 静态导出：`NEXT_EXPORT=1 next build` 产出纯静态目录到 web/out，可直接丢进
// nginx web 根目录运行。开发(next dev)不设该变量，保留 /api 反代与热更新。
const isExport = process.env.NEXT_EXPORT === "1";
// Vercel demo：整站走 mock，无后端，无需 /api 反代。
const isMock = process.env.NEXT_PUBLIC_MOCK === "1";
// プライベート帯 172.16.0.0/12 は第 2 オクテットが 16〜31 にまたがるため、1 つずつ並べる。
const private172DevOrigins = Array.from({ length: 16 }, (_, i) => `172.${16 + i}.*.*`);

/** @type {import('next').NextConfig} */
const nextConfig = {
  // 避免父目录的 lockfile 影响根目录推断及资源路径生成。
  turbopack: { root: fileURLToPath(new URL(".", import.meta.url)) },
  reactCompiler: true,
  // 開発時に /_next/* や HMR へのアクセスを許可するオリジン。
  // 既定はローカルホストとプライベート LAN 帯のみに制限し、LIMINWALL_ALLOWED_DEV_ORIGINS（カンマ区切り）で上書きできる。
  allowedDevOrigins: process.env.LIMINWALL_ALLOWED_DEV_ORIGINS
    ? process.env.LIMINWALL_ALLOWED_DEV_ORIGINS.split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : ["localhost", "127.0.0.1", "192.168.*.*", "10.*.*.*", ...private172DevOrigins],
  compiler: {
    removeConsole: process.env.NODE_ENV === "production",
  },
  // CI の web ジョブは、型検査を `next typegen` のあとの tsc で 1 回だけ行い（ビルドが作る経路の型も含む）、
  // ビルドの中の型検査を LIMINWALL_SKIP_BUILD_TYPECHECK=1 で飛ばす。手元と Docker のビルドでは、これまでどおり検査する。
  typescript: { ignoreBuildErrors: process.env.LIMINWALL_SKIP_BUILD_TYPECHECK === "1" },
  ...(isExport
    ? {
        // 纯静态导出：无 Node 运行时；图片不经优化；每个路由产出 <route>/index.html。
        output: "export",
        images: { unoptimized: true },
        trailingSlash: true,
      }
    : isMock
      ? {
          // Vercel mock demo：无后端，不需要 /api 反代。
          images: { unoptimized: true },
        }
      : {
          // 开发：把 /api/* 反代到 Go 后端（默认 :8787，可用 AUTOPENTEST_API 覆盖）。
          async rewrites() {
            const backend = process.env.AUTOPENTEST_API ?? "http://localhost:8787";
            return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
          },
        }),
};

// next-intl プラグイン。リクエスト設定は src/i18n/request.ts に置く。i18n のパスルーティングは
// 使わないので、ミドルウェアは追加しない（静的エクスポート output: "export" と両立する）。
const withNextIntl = createNextIntlPlugin("./src/i18n/request.ts");

export default withNextIntl(nextConfig);
