export function safeHttpsUrl(raw: string | null | undefined): string | null {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return null;
    return parsed.href;
  } catch {
    return null;
  }
}

export function safeInternalHref(
  basePath: string,
  queryKey: string,
  value: string | number | null | undefined,
): string {
  if (!basePath.startsWith("/") || basePath.startsWith("//")) {
    throw new Error(`Unsafe internal route base path: ${basePath}`);
  }
  return `${basePath}?${encodeURIComponent(queryKey)}=${encodeURIComponent(String(value ?? ""))}`;
}

export function safeDownloadFilename(raw: string, fallback = "download.json"): string {
  const base = raw.split(/[\\/]/).pop() ?? "";
  const cleaned = Array.from(base)
    .filter((ch) => {
      const code = ch.charCodeAt(0);
      return code >= 32 && code !== 127;
    })
    .join("")
    .trim();
  if (!cleaned || cleaned === "." || cleaned === "..") return fallback;
  return cleaned;
}
