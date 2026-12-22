// UI translation layer.
//
// The English source text is the key: t("System logs") looks the string up in the active
// locale's dictionary and falls back to the key itself, so a missing entry shows English
// instead of breaking. Placeholders use {name}: t("{count} lines", { count: 3 }).
//
// The locale is read once when this module loads and never changes while a page is open;
// setLocale() stores the choice and reloads. That keeps t() usable anywhere (components,
// module constants, toasts, non-React helpers) without hooks or re-render plumbing.
//
// To translate the UI into another language, add locales/<code>.json and register it below.

export type Locale = "tr" | "en" | "es" | "fr" | "id" | "pt-BR" | "zh-CN" | "zh-TW" | "vi";

// Used when nothing is saved and the browser language is not one of LOCALES,
// and for the static prerender, which has no browser.
export const DEFAULT_LOCALE: Locale = "en";

export const LOCALES: { code: Locale; label: string }[] = [
  { code: "tr", label: "Türkçe" },
  { code: "en", label: "English" },
  { code: "es", label: "Español" },
  { code: "fr", label: "Français" },
  { code: "id", label: "Bahasa Indonesia" },
  { code: "pt-BR", label: "Português" },
  { code: "zh-CN", label: "简体中文" },
  { code: "zh-TW", label: "繁體中文（台灣）" },
  { code: "vi", label: "Tiếng Việt" },
];

const STORAGE_KEY = "artex.locale";

type Dictionary = Record<string, string>;

const DICTIONARIES: Record<Exclude<Locale, "en">, () => Promise<{ default: Dictionary }>> = {
  tr: () => import("./locales/tr.json"),
  es: () => import("./locales/es.json"),
  fr: () => import("./locales/fr.json"),
  id: () => import("./locales/id.json"),
  "pt-BR": () => import("./locales/pt-BR.json"),
  "zh-CN": () => import("./locales/zh-CN.json"),
  "zh-TW": () => import("./locales/zh-TW.json"),
  vi: () => import("./locales/vi.json"),
};

const INTL_LOCALES: Record<Locale, string> = {
  tr: "tr-TR",
  en: "en-US",
  es: "es-ES",
  fr: "fr-FR",
  id: "id-ID",
  "pt-BR": "pt-BR",
  "zh-CN": "zh-CN",
  "zh-TW": "zh-TW",
  vi: "vi-VN",
};

function detectLocale(): Locale {
  // Prerendering (static export) has no window: it renders the default locale.
  if (typeof window === "undefined") return DEFAULT_LOCALE;
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    const match = LOCALES.find((l) => l.code === saved);
    if (match) return match.code;
  } catch {
    /* storage blocked: fall through to the browser language */
  }
  for (const lang of window.navigator.languages ?? [window.navigator.language]) {
    const tag = lang?.toLowerCase();
    if (!tag) continue;
    const base = tag.split("-")[0];
    if (base === "zh") {
      return /^zh-(?:hant|tw|hk|mo)(?:-|$)/.test(tag) ? "zh-TW" : "zh-CN";
    }
    // Prefer a full BCP 47 match, then the available locale for that language.
    const match =
      LOCALES.find((l) => l.code.toLowerCase() === tag) ??
      LOCALES.find((l) => l.code.toLowerCase().split("-")[0] === base);
    if (match) return match.code;
  }
  return DEFAULT_LOCALE;
}

export const locale: Locale = detectLocale();

/** BCP 47 tag for Intl / toLocaleString calls, e.g. date.toLocaleString(intlLocale). */
export const intlLocale = INTL_LOCALES[locale];

async function loadDictionary(): Promise<Dictionary | null> {
  if (locale === "en") return {};
  try {
    return (await DICTIONARIES[locale]()).default;
  } catch {
    return null;
  }
}

const loaded = await loadDictionary();
const dict = loaded ?? {};

if (typeof document !== "undefined") document.documentElement.lang = loaded ? locale : "en";

export type TVars = Record<string, string | number>;

export function t(key: string, vars?: TVars): string {
  const s = Object.hasOwn(dict, key) ? dict[key] : key;
  if (!vars) return s;
  return s.replace(/\{(\w+)\}/g, (m, name: string) => (Object.hasOwn(vars, name) ? String(vars[name]) : m));
}

export function setLocale(next: Locale) {
  if (next === locale) return;
  try {
    window.localStorage.setItem(STORAGE_KEY, next);
  } catch {
    /* storage blocked: fall back to browser-language detection on reload */
  }
  window.location.reload();
}
