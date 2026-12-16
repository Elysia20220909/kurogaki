"use client";

import { useEffect, useState } from "react";

import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = { id: "1", name: "Liminwall", username: "liminwall", email: "", avatar: "", role: "operator" };

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(() => auth.getCurrentUser() ?? FALLBACK);

  useEffect(() => {
    const sync = () => {
      const current = auth.getCurrentUser();
      if (current) setUser(current);
    };
    sync();
    return auth.subscribe(sync);
  }, []);

  return user;
}
