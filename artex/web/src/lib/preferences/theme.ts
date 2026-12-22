import { t } from "@/i18n";

// The three AutoAR themes. The choice belongs to AutoAR and is shared with it:
// localStorage["autoar_theme"], plus a message while AutoAR shows this app in a frame.
export const THEME_STORAGE_KEY = "autoar_theme";

export const THEME_OPTIONS = [
  { label: t("Light"), value: "light" },
  { label: t("Graphite"), value: "graphite" },
  { label: t("Midnight"), value: "midnight" },
] as const;

export type Theme = (typeof THEME_OPTIONS)[number]["value"];

// parseTheme reads a stored or received value the way AutoAR does: nothing saved
// is light, and any other unknown value is graphite.
export function parseTheme(raw: string | null | undefined): Theme {
  if (!raw) return "light";
  return raw === "light" || raw === "midnight" ? raw : "graphite";
}

export function readStoredTheme(): Theme {
  try {
    return parseTheme(localStorage.getItem(THEME_STORAGE_KEY));
  } catch {
    // Storage blocked: keep what the document already shows.
    return parseTheme(document.documentElement.getAttribute("data-theme"));
  }
}

export function saveTheme(theme: Theme): void {
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Storage blocked: the choice lasts until the page is closed.
  }
}

export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  if (root.getAttribute("data-theme") === theme && root.classList.contains("dark") === (theme !== "light")) return;
  root.classList.add("disable-transitions");
  root.setAttribute("data-theme", theme);
  root.classList.toggle("dark", theme !== "light");
  root.style.colorScheme = theme === "light" ? "light" : "dark";
  requestAnimationFrame(() => root.classList.remove("disable-transitions"));
}

// subscribeToTheme reports a theme picked in AutoAR: the storage event covers every
// other page of this origin, the message covers a browser that blocks storage.
export function subscribeToTheme(onChange: (theme: Theme) => void): () => void {
  const onStorage = (event: StorageEvent) => {
    if (event.key === THEME_STORAGE_KEY) onChange(parseTheme(event.newValue));
  };
  const onMessage = (event: MessageEvent) => {
    if (event.origin !== window.location.origin) return;
    const data = event.data as { type?: unknown; theme?: unknown } | null;
    if (data?.type === "autoar-theme" && typeof data.theme === "string") onChange(parseTheme(data.theme));
  };
  window.addEventListener("storage", onStorage);
  window.addEventListener("message", onMessage);
  return () => {
    window.removeEventListener("storage", onStorage);
    window.removeEventListener("message", onMessage);
  };
}
