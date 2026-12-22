import type { UserRole } from "@/lib/types";

const APPROVALS = new Set(["/system/intercept", "/system/intercept/approvals"]);

// isAdmin decides whether a control only an admin may use is offered. An unknown
// role (still loading) counts as a member.
export function isAdmin(role: UserRole | undefined): boolean {
  return role === "admin" || role === "service";
}

// isAdminPage reports whether a page holds the engine's settings or stored
// secrets. Members use every other page, the approvals included.
export function isAdminPage(pathname: string): boolean {
  const path = pathname.replace(/\/+$/, "");
  // Asset sync sets up and reads an MCP server, which is configuration.
  if (path === "/function/sync") return true;
  return (path === "/system" || path.startsWith("/system/")) && !APPROVALS.has(path);
}

// canOpen answers for a menu entry. An unknown role (still loading) counts as a
// member, so an admin entry never appears and then vanishes.
export function canOpen(pathname: string, role: UserRole | undefined): boolean {
  return !isAdminPage(pathname) || isAdmin(role);
}
