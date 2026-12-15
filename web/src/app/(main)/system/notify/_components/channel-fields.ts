// 渠道字段表与配置值的解析工具。
//
// 与页面拆开是因为这一份是**数据**而不是视图：它描述每种渠道有哪些字段、
// 各自该用什么控件，以及表单文本到配置值（JSON）的双向转换。
// 单独放一个文件后，新增渠道只需要动这里，页面本身不必改。
//
// 本文件是纯数据模块（非 client component），不能调用 useTranslations。
// 所以文案不写死在这里，而是存 i18n 键（notifyPage 命名空间），由渲染它们的
// 组件（page.tsx / channel-form.tsx）用 t() 解析——键是 ASCII，上游中文原文
// 保留在 messages/zh.json。渠道类型展示名改走 notifyPage.kind.<kind>。

// 各渠道的配置字段定义。
//
// 这里刻意保留一份前端字段表，而不是让后端下发 schema：后端只负责
// Validate（必填/格式），UI 需要的是布局与控件类型，两者关注的不是同一件事。
// 唯一的耦合点是 secret_keys —— 哪些字段该渲染成密码框由后端给出，
// 因为只有渠道实现自己清楚哪些值算凭据（企业微信的整个 Webhook 就是凭据，
// 而钉钉的只是其中一个 secret）。新增渠道时这里少一个条目只会让表单变空白，
// 不会静默出错（下面的 hasFields 会提示）。
//
// label / help / options[].label 存的是 notifyPage 命名空间下的 i18n 键，
// placeholder 保留字面值（URL、示例，不翻译）。
import type { NotificationChannel, NotificationFilter } from "@/lib/types";

export type FieldKind = "text" | "password" | "number" | "select" | "textarea" | "switch" | "kv" | "list";
export interface FieldDef {
  key: string;
  /** notifyPage 命名空间下的 i18n 键 */
  label: string;
  kind: FieldKind;
  placeholder?: string;
  /** notifyPage 命名空间下的 i18n 键 */
  help?: string;
  /** options[].label 也是 i18n 键 */
  options?: { value: string; label: string }[];
}
export const CHANNEL_FIELDS: Record<string, FieldDef[]> = {
  dingtalk: [
    {
      key: "webhook",
      label: "field.dingtalk.webhook.label",
      kind: "text",
      placeholder: "https://oapi.dingtalk.com/robot/send?access_token=...",
    },
    {
      key: "secret",
      label: "field.dingtalk.secret.label",
      kind: "password",
      help: "field.dingtalk.secret.help",
    },
  ],
  feishu: [
    {
      key: "webhook",
      label: "field.feishu.webhook.label",
      kind: "text",
      placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/...",
    },
    { key: "secret", label: "field.feishu.secret.label", kind: "password", help: "field.feishu.secret.help" },
  ],
  wecom: [
    {
      key: "webhook",
      label: "field.wecom.webhook.label",
      kind: "text",
      placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...",
    },
  ],
  webhook: [
    {
      key: "url",
      label: "field.webhook.url.label",
      kind: "text",
      placeholder: "https://your-endpoint.example.com/hook",
    },
    {
      key: "method",
      label: "field.webhook.method.label",
      kind: "select",
      options: [
        { value: "POST", label: "field.webhook.method.opt.POST" },
        { value: "PUT", label: "field.webhook.method.opt.PUT" },
        { value: "PATCH", label: "field.webhook.method.opt.PATCH" },
        { value: "GET", label: "field.webhook.method.opt.GET" },
      ],
    },
    { key: "headers", label: "field.webhook.headers.label", kind: "kv", help: "field.webhook.headers.help" },
    {
      key: "body_template",
      label: "field.webhook.body_template.label",
      kind: "textarea",
      help: "field.webhook.body_template.help",
    },
  ],
  telegram: [
    { key: "bot_token", label: "field.telegram.bot_token.label", kind: "password", placeholder: "123456:ABC-DEF..." },
    { key: "chat_id", label: "field.telegram.chat_id.label", kind: "text", placeholder: "-1001234567890" },
    {
      key: "base_url",
      label: "field.telegram.base_url.label",
      kind: "text",
      placeholder: "https://api.telegram.org",
      help: "field.telegram.base_url.help",
    },
  ],
  email: [
    { key: "host", label: "field.email.host.label", kind: "text", placeholder: "smtp.example.com" },
    {
      key: "port",
      label: "field.email.port.label",
      kind: "number",
      placeholder: "587",
      help: "field.email.port.help",
    },
    { key: "username", label: "field.email.username.label", kind: "text" },
    { key: "password", label: "field.email.password.label", kind: "password" },
    { key: "from", label: "field.email.from.label", kind: "text", placeholder: "liminwall@example.com" },
    { key: "to", label: "field.email.to.label", kind: "list", help: "field.email.to.help" },
    { key: "tls", label: "field.email.tls.label", kind: "switch", help: "field.email.tls.help" },
  ],
};

// value 是过滤用的 min_severity 值，label 是 notifyPage.severityOpt.* 的 i18n 键。
export const SEVERITY_OPTIONS = [
  { value: "", label: "severityOpt.all" },
  { value: "low", label: "severityOpt.low" },
  { value: "medium", label: "severityOpt.medium" },
  { value: "high", label: "severityOpt.high" },
  { value: "critical", label: "severityOpt.critical" },
];

export type ChannelForm = {
  name: string;
  kind: string;
  mode: "realtime" | "digest";
  enabled: boolean;
  ratePerMin: string;
  config: Record<string, unknown>;
  minSeverity: string;
  includeText: string;
  excludeText: string;
  taskIDsText: string;
  assetIDsText: string;
  onStatusChange: boolean;
  muteContainment: boolean;
};

export const emptyForm = (kind: string): ChannelForm => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
  muteContainment: false,
});

export function formFromChannel(ch: NotificationChannel): ChannelForm {
  const f = ch.filter;
  return {
    name: ch.name,
    kind: ch.kind,
    mode: ch.mode,
    enabled: ch.enabled,
    ratePerMin: String(ch.rate_per_min),
    // 后端回显的 config 里凭据是掩码值；原样放进表单，提交时原样送回，
    // 后端据此保留库中原值。
    config: { ...ch.config },
    minSeverity: f.min_severity ?? "",
    includeText: (f.vulnclass_include ?? []).join("\n"),
    excludeText: (f.vulnclass_exclude ?? []).join("\n"),
    taskIDsText: (f.task_ids ?? []).join(","),
    assetIDsText: (f.asset_ids ?? []).join(","),
    onStatusChange: f.on_status_change ?? false,
    muteContainment: f.mute_containment ?? false,
  };
}

// buildChannelConfig 把表单状态转成渠道 config。
//
// 唯一的规则，两类值：
//   - 掩码值（"__masked__..."）原样送回 → 后端解读为「这个字段没改，保留库中原值」
//   - 其余一律按用户输入提交，空串即「清空该字段」
//
// 之所以不特殊照顾凭据字段（比如「凭据留空就跳过」），是因为那会让用户**无法清除**
// 一个设错的密钥——界面上没有任何操作能表达「我要把它删掉」。现在的规则下，
// 清空输入框就等于清空该字段，语义唯一且用户可控。
// 掩码值不会出现在输入框里（见 ConfigField），所以「框里有字」永远等于
// 「用户主动填的」。
export function buildChannelConfig(form: ChannelForm): Record<string, unknown> {
  const defs = CHANNEL_FIELDS[form.kind] ?? [];
  const out: Record<string, unknown> = {};
  for (const d of defs) {
    const raw = form.config[d.key];
    if (d.kind === "switch") {
      out[d.key] = raw === true;
      continue;
    }
    if (typeof raw === "string" && raw.startsWith("__masked__")) {
      out[d.key] = raw;
      continue;
    }
    if (d.kind === "number") {
      const n = Number(raw);
      out[d.key] = Number.isFinite(n) && n > 0 ? n : 0;
      continue;
    }
    if (d.kind === "kv") {
      out[d.key] = parseKV(String(raw ?? ""));
      continue;
    }
    if (d.kind === "list") {
      out[d.key] = String(raw ?? "")
        .split(/[\s,，]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      continue;
    }
    out[d.key] = String(raw ?? "").trim();
  }
  return out;
}

// channelConfigForUpdate は、編集ドロワーで保存するときに送る config を返す。
// undefined なら config を送らない。
//
// 保存済みの設定を復号できないチャネル（RFC 0006）は、設定欄が空のまま開く。
// 種類を変えず、設定欄に何も入れていなければ config を送らない。空の設定を送ると、
// サーバーはそれで置き換えようとして必須の項目の検査で断るので、名前の変更や
// 無効化もできなくなる。config の無い更新なら、サーバーは保存値に触れず、
// 元の jwt.key を戻せば設定も読める。
export function channelConfigForUpdate(
  form: ChannelForm,
  editing: NotificationChannel,
): Record<string, unknown> | undefined {
  const config = buildChannelConfig(form);
  if (!editing.config_unreadable || form.kind !== editing.kind) {
    return config;
  }
  const untouched = buildChannelConfig(formFromChannel(editing));
  return JSON.stringify(config) === JSON.stringify(untouched) ? undefined : config;
}

export function buildChannelFilter(form: ChannelForm): NotificationFilter {
  return {
    min_severity: form.minSeverity || undefined,
    vulnclass_include: parseKeywords(form.includeText),
    vulnclass_exclude: parseKeywords(form.excludeText),
    task_ids: parseIDs(form.taskIDsText),
    asset_ids: parseIDs(form.assetIDsText),
    on_status_change: form.onStatusChange,
    mute_containment: form.muteContainment,
  };
}

// parseKV 解析「每行 KEY=VALUE」的文本域。
export function parseKV(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i > 0) out[t.slice(0, i).trim()] = t.slice(i + 1).trim();
  }
  return out;
}
// parseIDs 解析逗号/空白分隔的 id 列表。分隔符保留全角逗号「，」：
// 用户可能从别处粘贴带全角逗号的列表，这是输入解析逻辑而非展示文案。
export function parseIDs(text: string): number[] {
  return text
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Number(s))
    .filter((n) => Number.isFinite(n) && n > 0);
}
// parseKeywords 解析行/逗号分隔的关键词列表（漏洞类型名可能含空格，所以按行或逗号切）。
// 同样保留全角逗号「，」作为分隔符（输入解析，非展示）。
export function parseKeywords(text: string): string[] {
  return text
    .split(/[\n,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
