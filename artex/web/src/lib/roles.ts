import type { UserRole } from "@/lib/types";

// The pages that members do not have. AutoAR's own are Users, Keys and Money Management;
// here it is the list of MCP servers.
const CLOSED = ["/system/mcp"];

// isAdmin decides whether a control that changes something is offered. Members have them
// all, on every page they can open. An unknown role (still loading) has none.
export function isAdmin(role: UserRole | undefined): boolean {
  return role !== undefined;
}

// canOpen answers for a menu entry. An unknown role (still loading) counts as a
// member, so a closed entry never appears and then vanishes.
export function canOpen(pathname: string, role: UserRole | undefined): boolean {
  const path = pathname.replace(/\/+$/, "");
  const closed = CLOSED.some((page) => path === page || path.startsWith(`${page}/`));
  return !closed || role === "admin" || role === "service";
}

// canChangeFile keeps the top folders as they are while the role is not known yet.
export function canChangeFile(path: string, role: UserRole | undefined): boolean {
  return isAdmin(role) || path.includes("/");
}
