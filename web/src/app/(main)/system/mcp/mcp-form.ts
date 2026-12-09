// MCP サーバーの編集フォームと、保存するときに送る内容（RFC 0006 第 3 段階）。
//
// サーバーは環境変数・ヘッダーの値を伏せ字で返す。伏せ字のまま送ると、サーバーは同じ名前の保存値を使う。
// 保存値を復号できないサーバー（env_unreadable）は欄が空のまま開き、空のまま保存するときは env を
// 送らない。送らなければ、サーバーは保存値に触れない（元の jwt.key を戻せば読める）。
import type { MCPServer } from "@/lib/types";

export type Transport = "stdio" | "http" | "sse";
export type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
};

export function parseEnv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf("=");
    if (idx > 0) {
      const key = trimmed.slice(0, idx).trim();
      if (key) out[key] = trimmed.slice(idx + 1).trim();
    }
  }
  return out;
}

export function envToText(env: Record<string, string> | undefined): string {
  return Object.entries(env ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

export function argsToText(args: string[] | undefined): string {
  return (args ?? []).join("\n");
}

export function parseArgs(text: string): string[] {
  if (!text) return [];
  return text.split(/\r?\n/).filter((line) => line.length > 0);
}

export function formFromServer(s: MCPServer): FormState {
  return {
    name: s.name,
    transport: s.transport,
    command: s.command ?? "",
    args: argsToText(s.args),
    url: s.url ?? "",
    env: envToText(s.env),
    insecure: s.insecure ?? false,
  };
}

export function serverPayload(form: FormState, editing: MCPServer | null): Partial<MCPServer> {
  const env = parseEnv(form.env);
  // 復号できない保存値は、空欄のまま保存しても残す（env を送らない）。
  const keepUnreadable = editing?.env_unreadable === true && Object.keys(env).length === 0;
  // stdio の引数欄が未編集なら保存済み配列をそのまま返し、1 引数内の空白や特殊文字を崩さない。
  // http / sse は引数欄を出さないため、同じトランスポートの編集では保存済み args をそのまま残す（#236）。
  const stdioArgs =
    editing && editing.transport === "stdio" && form.args === argsToText(editing.args)
      ? [...(editing.args ?? [])]
      : parseArgs(form.args);
  const remoteArgs =
    editing && editing.transport === form.transport ? [...(editing.args ?? [])] : ([] as string[]);
  const base =
    form.transport !== "stdio"
      ? { transport: form.transport, url: form.url.trim(), command: "", args: remoteArgs, insecure: form.insecure } // リモートでは env がリクエストヘッダーになる
      : {
          transport: "stdio" as const,
          command: form.command.trim(),
          args: stdioArgs,
          insecure: false,
        };
  return {
    ...(editing ? { id: editing.id } : {}),
    name: form.name.trim(),
    enabled: editing ? editing.enabled : true,
    ...base,
    ...(keepUnreadable ? {} : { env }),
  };
}

// 有効・無効の切り替えは env を送らない。サーバーは保存値をそのまま使う（伏せ字を往復させない）。
export function togglePayload(s: MCPServer): Partial<MCPServer> {
  const { env: _env, env_unreadable: _unreadable, tools: _tools, ...rest } = s;
  return { ...rest, enabled: !s.enabled };
}
