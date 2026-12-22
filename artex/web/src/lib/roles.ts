import type { UserRole } from "@/lib/types";

const APPROVALS = new Set(["/system/intercept", "/system/intercept/approvals"]);

// isAdminPage reports whether a page holds the engine's settings or stored
// secrets. Members use every other page, the approvals included.
export function isAdminPage(pathname: string): boolean {
  const path = pathname.replace(/\/+$/, "");
  return (path === "/system" || path.startsWith("/system/")) && !APPROVALS.has(path);
}

// canOpen answers for a menu entry. An unknown role (still loading) counts as a
// member, so an admin entry never appears and then vanishes.
export function canOpen(pathname: string, role: UserRole | undefined): boolean {
  return !isAdminPage(pathname) || role === "admin" || role === "service";
}
