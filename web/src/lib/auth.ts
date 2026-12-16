export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

const LEGACY_TOKEN_KEY = "liminwall_token";

let sessionActive = false;
let sessionSeq = 0;
let cachedUser: CurrentUser | null = null;
const listeners = new Set<() => void>();

function notifyListeners(): void {
  for (const listener of listeners) listener();
}

function buildUser(username = "Liminwall"): CurrentUser {
  const clean = username.trim() || "Liminwall";
  return {
    id: "1",
    name: clean,
    username: clean.toLowerCase(),
    email: "",
    avatar: "",
    role: "operator",
  };
}

export const auth = {
  markAuthenticated(username = "Liminwall"): void {
    if (!sessionActive) sessionSeq += 1;
    sessionActive = true;
    cachedUser = buildUser(username);
    notifyListeners();
  },

  clearSession(): void {
    sessionActive = false;
    sessionSeq += 1;
    cachedUser = null;
    if (typeof window !== "undefined") {
      try {
        localStorage.removeItem(LEGACY_TOKEN_KEY);
      } catch {
        // ignore storage access failure
      }
    }
    notifyListeners();
  },

  getSessionCacheKey(): string {
    if (process.env.NEXT_PUBLIC_MOCK === "1") return "mock-demo";
    return sessionActive ? `cookie-${sessionSeq}` : "cookie-anon";
  },

  getCurrentUser(): CurrentUser | null {
    if (cachedUser) return cachedUser;
    if (process.env.NEXT_PUBLIC_MOCK === "1") return buildUser("Liminwall");
    return null;
  },

  subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },
};
