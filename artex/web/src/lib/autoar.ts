// The messages between this app and the AutoAR page that shows it in a frame.
// Both sides are on one origin; anything from another origin is ignored.

export const ROUTE_MESSAGE = "autoar-hunt:route";
export const NAVIGATE_MESSAGE = "autoar-hunt:navigate";

export function isFramed(): boolean {
  return typeof window !== "undefined" && window.self !== window.top;
}

// routePath is the path as AutoAR sees it: without /hunt, with a trailing slash
// (as the static export serves it) and with the query.
export function routePath(pathname: string, search: string): string {
  const path = pathname.endsWith("/") ? pathname : `${pathname}/`;
  const query = search.replace(/^\?/, "");
  return query ? `${path}?${query}` : path;
}

// appPath returns the path of a navigate message when it is a page of this app,
// or null: only a path with a single leading "/", never another origin.
export function appPath(path: unknown): string | null {
  if (typeof path !== "string" || !path.startsWith("/") || path.includes("\\")) return null;
  // Browsers drop tabs and newlines inside a URL, which would turn "/\t/host" into "//host".
  // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what is refused here.
  if (/[\u0000-\u001f\u007f]/.test(path)) return null;
  const base = "http://app.invalid";
  try {
    const url = new URL(path, base);
    // Checked after the URL parser resolved dot segments: "/..//host" becomes "//host".
    if (url.origin !== base || url.pathname.startsWith("//")) return null;
    return url.pathname + url.search + url.hash;
  } catch {
    return null;
  }
}

// The pages AutoAR's own menu links to (the data-hunt-path entries in its
// index.html; autoar.test.mjs keeps the two equal). The More menu has the rest.
export const AUTOAR_MENU_PATHS = [
  "/function/tasks/",
  "/function/findings/",
  "/function/traffic/",
  "/function/assets/",
  "/chat/",
  "/system/intercept/",
  "/system/llm/",
  "/system/mcp/",
  "/system/skills/",
  "/system/agents/",
  "/system/settings/",
];

export function inAutoarMenu(url: string): boolean {
  return AUTOAR_MENU_PATHS.includes(routePath(url, ""));
}
