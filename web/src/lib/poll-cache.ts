// Remembers the last body of a polled GET together with its ETag, so the next
// poll can ask the server "has this changed?" (If-None-Match) and reuse the
// remembered body when the answer is 304 Not Modified.
//
// The browser's own HTTP cache is not used for this: a request that carries
// If-None-Match bypasses it, and the 304 then reaches the caller as is. An
// entry is tied to the token it was fetched with, so a different sign-in never
// revalidates against another session's body.

type Entry = { etag: string; token: string | null; value: unknown };

export class PollCache {
  readonly #entries = new Map<string, Entry>();
  readonly #limit: number;

  constructor(limit = 32) {
    this.#limit = limit;
  }

  // The remembered entry to revalidate, or undefined when the next request
  // must be unconditional.
  lookup(key: string, token: string | null): Entry | undefined {
    const entry = this.#entries.get(key);
    if (!entry || entry.token !== token) return undefined;
    // Re-insert so the most recently used key is evicted last.
    this.#entries.delete(key);
    this.#entries.set(key, entry);
    return entry;
  }

  // Keeps a 200 body. A response without an ETag drops the old entry instead,
  // so a stale body is never revalidated against a validator it did not have.
  remember(key: string, token: string | null, etag: string | null, value: unknown): void {
    this.#entries.delete(key);
    if (!etag) return;
    this.#entries.set(key, { etag, token, value });
    while (this.#entries.size > this.#limit) {
      const oldest = this.#entries.keys().next().value;
      if (oldest === undefined) break;
      this.#entries.delete(oldest);
    }
  }

  get size(): number {
    return this.#entries.size;
  }
}
