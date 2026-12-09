import { EventSource } from "eventsource";

export function connectEventStream(
  path: string,
  base: string,
  origin: string,
  getToken: () => string | null,
): EventSource {
  const url = new URL(`${base.replace(/\/$/, "")}${path}`, origin);
  url.searchParams.delete("token");
  const sameOrigin = url.origin === origin;
  return new EventSource(url, {
    fetch: (input, init) => {
      const headers = new Headers(init.headers);
      if (!sameOrigin) {
        const token = getToken();
        if (token) headers.set("Authorization", `Bearer ${token}`);
      }
      return globalThis.fetch(input, {
        ...init,
        headers,
        credentials: sameOrigin ? "same-origin" : "omit",
        redirect: sameOrigin ? "follow" : "error",
      });
    },
  });
}
