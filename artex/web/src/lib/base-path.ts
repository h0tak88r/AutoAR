// The app is served under this path of AutoAR's origin. next.config.mjs uses the
// same value (scripts/base-path.test.mjs keeps the two equal).
//
// Next adds it to <Link>, the router, chunks and app icons by itself, and leaves
// it out of usePathname(). Everything else needs withBasePath: API and SSE
// requests, plain <img>/<a>/<source> and window.location.
export const BASE_PATH = "/hunt";

// withBasePath prefixes an app-absolute path once: "/api/x" -> "/hunt/api/x".
export function withBasePath(path: string): string {
  return path === BASE_PATH || path.startsWith(`${BASE_PATH}/`) ? path : `${BASE_PATH}${path}`;
}

// AutoAR's own pages; its login is shown there when nobody is signed in.
export const AUTOAR_HOME = "/ui/";
