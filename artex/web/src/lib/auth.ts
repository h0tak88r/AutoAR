import { AUTOAR_HOME } from "@/lib/base-path";

// AutoAR's session token. AutoAR writes and removes it; this app only reads it.
const TOKEN_KEY = "autoar_local_token";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  // Mock demo: there is no login, so any value lets the pages open.
  if (process.env.NEXT_PUBLIC_MOCK === "1") return "mock-demo";
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null; // storage blocked: same as signed out
  }
}

// goToLogin leaves for AutoAR's login after the API answered 401, or when there is
// no token. It moves the whole tab, also when this app is shown inside AutoAR.
export function goToLogin(): void {
  if (typeof window === "undefined") return;
  (window.top ?? window).location.href = AUTOAR_HOME;
}
