/**
 * Script: extract-i18n.ts
 *
 * Liminwall 日本語版 — UI 文字列の一次抽出器。
 *
 * `src/` 以下のすべての `.ts`/`.tsx` を TypeScript AST で解析し、ユーザーに見える
 * ハードコードされた中国語文字列だけを抜き出す。抽出対象は三種類。
 *   1) 文字列リテラル            例) title: "仪表盘"
 *   2) テンプレートリテラル      例) `已删除 ${n} 个对话` → "已删除 {var0} 个对话"
 *   3) JSX テキストノード        例) <span>故障转移</span>
 * コメント（`//`、`/* *\/`）は AST ノードではないので自然に除外される。先行・後行コメントに
 * 含まれる中国語は翻訳対象ではない（BRIEF: コメント翻訳は優先度が最も低い）。
 *
 * 成果物（web/messages/）:
 *   - zh.json          名前空間でネストした { キー: "原文の中国語" }  （上流照合用に原文を保存）
 *   - ja.json          画面の日本語。このスクリプトは上書きしない（手で訳した正本）
 *   - zh.sources.json  キーごとの出典（ファイル:行）・種類・プレースホルダ — 配線とドリフト追跡用
 *
 * 再抽出は非破壊である。抽出が作る最上位名前空間（ファイルパス基準:
 * app・components・lib など）だけをコードから更新し、それ以外の「キュレーション名前空間」
 * （手で訳してある nav・search・header など）は既存ファイルのまま残す。規則:
 * 抽出名前空間はインベントリなので手で直さず、実行時の翻訳はキュレーション
 * 名前空間にだけ置く。そうすれば再抽出が翻訳を上書きしない。
 *
 * 名前空間はファイルパスから得る。例) src/app/(main)/system/llm/page.tsx
 *   → app.main.system.llm.page  （ルートグループの括弧を除き、_フォルダのアンダースコアを除く）
 * キーは原文の sha1 先頭 8 文字。順序やファイルが変わっても同じ文言は同じキーになり、
 * 再実行の diff が小さい（上流アップデートの照合に有利）。
 *
 * 実行:  npm run extract:i18n
 */

import * as ts from "typescript";

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const SRC_DIR = path.resolve(__dirname, "..");
const MESSAGES_DIR = path.resolve(__dirname, "../../messages");
const REPO_WEB_DIR = path.resolve(__dirname, "../..");

/** 漢字（Han）を 1 字以上含むか。UI 翻訳対象を判定する唯一の基準。 */
const HAN = /\p{Script=Han}/u;

/** 抽出から除くディレクトリ（パーサ自身とビルド成果物）。 */
const SKIP_DIRS = new Set(["scripts", "node_modules", ".next"]);

type Kind = "string" | "template" | "jsx";

interface Message {
  ns: string;
  key: string;
  text: string;
  kind: Kind;
  placeholders: string[]; // テンプレートの ${...} 元の式（参考）
  occurrences: string[]; // "相対パス:行"
}

/** src 基準の相対パス → ドットで結んだ名前空間。 */
function toNamespace(absFile: string): string {
  const rel = path.relative(SRC_DIR, absFile).replace(/\.[tj]sx?$/, "");
  return rel
    .split(path.sep)
    .map((seg) =>
      seg
        .replace(/^\((.*)\)$/, "$1") // (main) → main  （ルートグループ）
        .replace(/^_/, "") // _components → components
        .replace(/[^A-Za-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, ""),
    )
    .filter(Boolean)
    .join(".");
}

function hashKey(text: string): string {
  return crypto.createHash("sha1").update(text).digest("hex").slice(0, 8);
}

/** ディレクトリを再帰的に走査して .ts/.tsx ファイルを集める。 */
function collectFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      collectFiles(path.join(dir, entry.name), out);
    } else if (/\.(ts|tsx)$/.test(entry.name)) {
      out.push(path.join(dir, entry.name));
    }
  }
  return out;
}

/** テンプレートリテラルを「リテラル部分 + {varN}」に再構成する。戻り値 null = リテラル部分に漢字がない。 */
function reconstructTemplate(node: ts.TemplateExpression): { text: string; placeholders: string[] } | null {
  let text = node.head.text;
  const placeholders: string[] = [];
  node.templateSpans.forEach((span, i) => {
    placeholders.push(span.expression.getText());
    text += `{var${i}}${span.literal.text}`;
  });
  // 漢字が ${} の中にだけあり固定文言になければ、その漢字は内部ノードとして別に拾われる。
  if (!HAN.test(node.head.text) && !node.templateSpans.some((s) => HAN.test(s.literal.text))) {
    return null;
  }
  return { text, placeholders };
}

/** JSX テキストの正規化: 両端の空白を除き、内部の連続空白／改行を 1 文字にする（ブラウザの描画規則と同じ）。 */
function normalizeJsxText(raw: string): string {
  return raw.replace(/\s+/g, " ").trim();
}

const messages = new Map<string, Message>(); // "ns\u0000key" → Message
const scannedFiles = collectFiles(SRC_DIR).sort();
const capturedLines = new Map<string, Set<number>>(); // ファイル → 抽出ノードが乗った行番号の集合
let fileWithHan = 0;

function record(ns: string, text: string, kind: Kind, placeholders: string[], relFile: string, line: number) {
  const key = hashKey(text);
  const id = `${ns}\u0000${key}`;
  let msg = messages.get(id);
  if (!msg) {
    msg = { ns, key, text, kind, placeholders, occurrences: [] };
    messages.set(id, msg);
  }
  const occ = `${relFile}:${line}`;
  if (!msg.occurrences.includes(occ)) msg.occurrences.push(occ);
}

for (const absFile of scannedFiles) {
  const source = fs.readFileSync(absFile, "utf8");
  if (!HAN.test(source)) continue;
  fileWithHan++;

  const relFile = path.relative(REPO_WEB_DIR, absFile);
  const ns = toNamespace(absFile);
  const scriptKind = absFile.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(absFile, source, ts.ScriptTarget.Latest, true, scriptKind);
  const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1;
  const markLine = (pos: number) => {
    const set = capturedLines.get(relFile) ?? new Set<number>();
    set.add(lineOf(pos));
    capturedLines.set(relFile, set);
  };

  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteralLike(node) && !ts.isTemplateExpression(node.parent)) {
      // 文字列リテラル + 置換のないテンプレート。（置換のあるテンプレートの head/middle はここには掛からない）
      if (HAN.test(node.text)) {
        record(ns, node.text, "string", [], relFile, lineOf(node.getStart(sf)));
        markLine(node.getStart(sf));
      }
    } else if (ts.isTemplateExpression(node)) {
      const r = reconstructTemplate(node);
      if (r) {
        record(ns, r.text, "template", r.placeholders, relFile, lineOf(node.getStart(sf)));
        markLine(node.getStart(sf));
      }
    } else if (ts.isJsxText(node)) {
      const text = normalizeJsxText(node.text);
      if (text && HAN.test(text)) {
        record(ns, text, "jsx", [], relFile, lineOf(node.getStart(sf)));
        markLine(node.getStart(sf));
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

// --- ネストした JSON の組み立て ---------------------------------------------------------
type Tree = { [k: string]: Tree | string };

function setNested(root: Tree, nsPath: string, key: string, value: string) {
  const segs = nsPath.split(".");
  let node: Tree = root;
  for (const seg of segs) {
    if (typeof node[seg] !== "object") node[seg] = {};
    node = node[seg] as Tree;
  }
  node[key] = value;
}

/** キーを再帰的にソートし、再実行の diff を最小にする。 */
function sortTree(t: Tree): Tree {
  const out: Tree = {};
  for (const k of Object.keys(t).sort()) {
    const v = t[k];
    out[k] = typeof v === "string" ? v : sortTree(v);
  }
  return out;
}

const zhTree: Tree = {};
const sources: Record<string, { text: string; kind: Kind; placeholders: string[]; occurrences: string[] }> = {};

for (const msg of messages.values()) {
  setNested(zhTree, msg.ns, msg.key, msg.text);
  sources[`${msg.ns}.${msg.key}`] = {
    text: msg.text,
    kind: msg.kind,
    placeholders: msg.placeholders,
    occurrences: msg.occurrences.sort(),
  };
}

const sortedSources: typeof sources = {};
for (const k of Object.keys(sources).sort()) sortedSources[k] = sources[k];

fs.mkdirSync(MESSAGES_DIR, { recursive: true });
const write = (name: string, data: unknown) =>
  fs.writeFileSync(path.join(MESSAGES_DIR, name), `${JSON.stringify(data, null, 2)}\n`, "utf8");

/** 既存のメッセージファイルを読む。無い、または壊れていれば空の木。 */
function readTree(name: string): Tree {
  try {
    return JSON.parse(fs.readFileSync(path.join(MESSAGES_DIR, name), "utf8")) as Tree;
  } catch {
    return {};
  }
}

/**
 * 非破壊マージ。抽出が新しく作った木（fresh）の最上位名前空間はコードが真実なので
 * そのまま使い、既存ファイル（existing）にだけある最上位名前空間（=手で訳したキュレーション
 * 名前空間）は残す。抽出名前空間の中の古い（上流から消えた）キーは自然に
 * 落ちる（上流の照合に有利）。
 */
function mergeCurated(fresh: Tree, existing: Tree): Tree {
  const extractedTop = new Set(Object.keys(fresh));
  const out: Tree = { ...fresh };
  for (const [ns, subtree] of Object.entries(existing)) {
    if (!extractedTop.has(ns)) out[ns] = subtree;
  }
  return out;
}

write("zh.json", sortTree(mergeCurated(zhTree, readTree("zh.json"))));
write("zh.sources.json", sortedSources);

// --- 要約レポート ------------------------------------------------------------
const byKind: Record<Kind, number> = { string: 0, template: 0, jsx: 0 };
const byNs = new Map<string, number>();
let totalOccurrences = 0;
for (const msg of messages.values()) {
  byKind[msg.kind]++;
  byNs.set(msg.ns, (byNs.get(msg.ns) ?? 0) + 1);
  totalOccurrences += msg.occurrences.length;
}

// カバレッジの見積もり: 漢字を含むソース行のうち、抽出ノードが乗った行の割合。
// 残りはほぼコメント（=翻訳対象外）。
let hanLines = 0;
let capturedHanLines = 0;
for (const absFile of scannedFiles) {
  const relFile = path.relative(REPO_WEB_DIR, absFile);
  const lines = fs.readFileSync(absFile, "utf8").split(/\r?\n/);
  const capSet = capturedLines.get(relFile) ?? new Set<number>();
  lines.forEach((ln, i) => {
    if (HAN.test(ln)) {
      hanLines++;
      if (capSet.has(i + 1)) capturedHanLines++;
    }
  });
}

const topNs = [...byNs.entries()].sort((a, b) => b[1] - a[1]).slice(0, 15);

console.log("─".repeat(64));
console.log("Liminwall i18n 抽出完了");
console.log("─".repeat(64));
console.log(`走査したファイル        : ${scannedFiles.length} (src/ 以下の .ts/.tsx。scripts は除く)`);
console.log(`漢字を含むファイル      : ${fileWithHan}`);
console.log(`一意なメッセージ(キー)  : ${messages.size}`);
console.log(`  ├─ 文字列リテラル      : ${byKind.string}`);
console.log(`  ├─ テンプレートリテラル : ${byKind.template}`);
console.log(`  └─ JSX テキスト        : ${byKind.jsx}`);
console.log(`出現位置の合計          : ${totalOccurrences} (重複使用を含む)`);
console.log(`名前空間の数            : ${byNs.size}`);
console.log("");
console.log(`漢字を含むソース行      : ${hanLines}`);
console.log(`  └─ 抽出で捉えた行      : ${capturedHanLines} (${((capturedHanLines / hanLines) * 100).toFixed(1)}%)`);
console.log(`     残り ${hanLines - capturedHanLines} 行は、ほとんどがコードコメント（翻訳対象外）`);
console.log("");
console.log("メッセージが多い名前空間 上位 15:");
for (const [ns, n] of topNs) console.log(`  ${String(n).padStart(4)}  ${ns}`);
console.log("");
console.log("出力: web/messages/{zh.json, zh.sources.json}（どちらもローカル用でコミットしない。ja.json は手翻訳の正本なので上書きしない）");
console.log("─".repeat(64));
