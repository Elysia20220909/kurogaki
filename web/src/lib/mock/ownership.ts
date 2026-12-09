// デモ用に、サーバーの「接続先をどう読むか」を写したもの。許可ルールの候補（#150）と、その有効化を断る判定に使う。
// どれもサーバーの関数と同じ答えを返すことを handler.test.mjs で確かめる。

// net.ParseIP・netip.ParseAddr と同じく、ゾーンのない IPv4（先頭のゼロは不可）か IPv6 を 16 バイトで読む。
// IPv4 は IPv4 射影の形（::ffff:a.b.c.d）で返す。
function parseIP(s: string): number[] | null {
  const v4 = parseIPv4(s);
  if (v4) return [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, ...v4];
  return parseIPv6(s);
}

function parseIPv4(s: string): number[] | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const bytes: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255) return null;
    bytes.push(Number(part));
  }
  return bytes;
}

function parseIPv6(s: string): number[] | null {
  if (!s.includes(":")) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groups = (half: string): number[] | null => {
    if (half === "") return [];
    const out: number[] = [];
    const parts = half.split(":");
    for (const [index, part] of parts.entries()) {
      if (index === parts.length - 1 && part.includes(".")) {
        const v4 = parseIPv4(part);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else if (/^[0-9a-f]{1,4}$/i.test(part)) {
        out.push(Number.parseInt(part, 16));
      } else {
        return null;
      }
    }
    return out;
  };
  const head = groups(halves[0]);
  const tail = halves.length === 2 ? groups(halves[1]) : [];
  if (!head || !tail) return null;
  // 埋め込みの IPv4 は最後のグループにだけ置ける。
  if (halves.length === 2 && halves[0].includes(".")) return null;
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const words = [...head, ...Array(missing).fill(0), ...tail];
  return words.flatMap((word) => [word >> 8, word & 0xff]);
}

const isV4Mapped = (b: number[]) => b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;

// netip.Addr.String() と同じ書き方。IPv4 と IPv4 射影は点で区切り、ほかは 0 が 2 グループ以上続く最初の最長の並びを :: にする。
export function canonicalIP(s: string): string | null {
  if (parseIPv4(s)) return s;
  const b = parseIPv6(s);
  if (!b) return null;
  if (isV4Mapped(b)) return `::ffff:${b.slice(12).join(".")}`;
  const words = Array.from({ length: 8 }, (_, i) => (b[2 * i] << 8) | b[2 * i + 1]);
  let best = { start: -1, length: 0 };
  for (let i = 0; i < 8; ) {
    let j = i;
    while (j < 8 && words[j] === 0) j++;
    if (j - i >= 2 && j - i > best.length) best = { start: i, length: j - i };
    i = j > i ? j : i + 1;
  }
  const hex = (from: number, to: number) => words.slice(from, to).map((w) => w.toString(16)).join(":");
  if (best.start < 0) return hex(0, 8);
  return `${hex(0, best.start)}::${hex(best.start + best.length, 8)}`;
}

// net.SplitHostPort が読めたときのホスト部分。読めなければ null。
function splitHostPort(hostport: string): string | null {
  const i = hostport.lastIndexOf(":");
  if (i < 0) return null;
  let host: string;
  let j = 0;
  let k = 0;
  if (hostport.startsWith("[")) {
    const end = hostport.indexOf("]");
    if (end < 0 || end + 1 !== i) return null;
    host = hostport.slice(1, end);
    j = 1;
    k = end + 1;
  } else {
    host = hostport.slice(0, i);
    if (host.includes(":")) return null;
  }
  if (hostport.slice(j).includes("[") || hostport.slice(k).includes("]")) return null;
  return host;
}

// db/target_ownership.go:105 の normalizeHost。
function normalizeHost(host: string): string {
  let h = host.trim();
  h = splitHostPort(h) ?? h;
  h = h.replace(/^\[/, "").replace(/\]$/, "");
  return h.toLowerCase().replace(/\.$/, "");
}

function integerIPv4Spelling(h: string): boolean {
  return /^(0x[0-9a-f]*|[0-9]+)$/.test(h);
}

const reservedSuffixes = [".localhost", ".test", ".example", ".invalid", ".internal", ".home.arpa"];

// db.HostNeedsOwnership（db/target_ownership.go:63）。名前は名前だけで決め、IP は私的・ループバック・リンクローカル・
// 未指定（0.0.0.0 と :: だけ）かどうかで決める。IPv4 射影の IPv6 は、その IPv4 として判定する。
export function hostNeedsOwnership(host: string): boolean {
  const h = normalizeHost(host);
  if (!h) return true;
  const ip = parseIP(h);
  if (ip) {
    if (isV4Mapped(ip)) {
      const [a, b, c, d] = ip.slice(12);
      const exempt =
        a === 10 ||
        (a === 172 && (b & 0xf0) === 16) ||
        (a === 192 && b === 168) ||
        a === 127 ||
        (a === 169 && b === 254) ||
        (a === 0 && b === 0 && c === 0 && d === 0);
      return !exempt;
    }
    const exempt =
      ip.every((x) => x === 0) ||
      (ip.slice(0, 15).every((x) => x === 0) && ip[15] === 1) ||
      (ip[0] & 0xfe) === 0xfc ||
      (ip[0] === 0xfe && (ip[1] & 0xc0) === 0x80);
    return !exempt;
  }
  if (integerIPv4Spelling(h)) return true;
  if (h === "localhost" || !h.includes(".")) return false;
  return !reservedSuffixes.some((suffix) => h.endsWith(suffix));
}

// server/containment.go:29 の readableHostName。
function readableHostName(target: string): boolean {
  if (target.length > 253) return false;
  return target
    .replace(/\.$/, "")
    .split(".")
    .every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

// torpolicy.HostIsOnion。
function hostIsOnion(raw: string): boolean {
  let h = raw.trim().toLowerCase();
  if (!h) return false;
  const scheme = h.indexOf("://");
  if (scheme >= 0) h = h.slice(scheme + 3);
  const rest = h.search(/[/?#]/);
  if (rest >= 0) h = h.slice(0, rest);
  h = h.slice(h.lastIndexOf("@") + 1);
  h = (splitHostPort(h) ?? h).replace(/\.$/, "");
  return h === "onion" || h.endsWith(".onion");
}

export const ALLOW_CANDIDATE_NOT_CONNECTION = "通信の拒否の記録だけを、許可ルールの候補にできます";
export const ALLOW_CANDIDATE_BAD_TARGET = "この記録の接続先は、許可ルールの候補にできません";

// server/allow_candidate.go:34 の allowCandidateRule。拒否した相手そのものを指す、無効の許可ルールの kind と pattern。
// IP は netip の書き方にそろえて保存する（allow_candidate.go:41）。
export function allowCandidateRule(event: { kind: string; target: string }): {
  kind: "exact_ip" | "exact_domain";
  pattern: string;
} {
  if (event.kind !== "http" && event.kind !== "socks5") throw new Error(ALLOW_CANDIDATE_NOT_CONNECTION);
  const host = event.target.replace(/\.$/, "").toLowerCase();
  const ip = canonicalIP(host);
  if (ip) return { kind: "exact_ip", pattern: ip };
  if (!readableHostName(host) || hostIsOnion(host)) throw new Error(ALLOW_CANDIDATE_BAD_TARGET);
  return { kind: "exact_domain", pattern: host };
}

// server/allow_candidate.go:52 の allowRuleEnableRefusal。有効な許可ルールが、確かめた所有のない公開された相手を
// 1 つ名指すときに断る理由。demo には確かめた所有がない。
export function allowRuleEnableRefusal(rule: {
  enabled: boolean;
  action?: string;
  kind: string;
  pattern: string;
}): string | undefined {
  if (!rule.enabled || rule.action !== "allow") return undefined;
  const refusal = `公開された対象の許可ルールは、所有を確かめてから有効にしてください: ${rule.pattern}`;
  let host = rule.pattern.trim();
  switch (rule.kind) {
    case "exact_domain":
    case "exact_ip":
      break;
    case "exact_url":
      try {
        host = new URL(host).hostname;
      } catch {
        return refusal;
      }
      break;
    default:
      return undefined;
  }
  return hostNeedsOwnership(host) ? refusal : undefined;
}

// net.ParseIP が読めるか（exact_ip の検査、server/asset_intercept.go:160）。
export const isIPAddress = (s: string) => parseIP(s) !== null;
