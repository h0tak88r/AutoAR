import type { UserRole } from "@/lib/types";

// The parts of /system that members use too. They decide approvals, and only read
// the agents, skills, tools and interception rules.
const SHARED = ["/system/agents", "/system/skills", "/system/tools", "/system/intercept"];

// isAdmin decides whether a control only an admin may use is offered. An unknown
// role (still loading) counts as a member.
export function isAdmin(role: UserRole | undefined): boolean {
  return role === "admin" || role === "service";
}

// isAdminPage reports whether a page holds the engine's settings or stored
// secrets. Members open every other page.
export function isAdminPage(pathname: string): boolean {
  const path = pathname.replace(/\/+$/, "");
  const under = (parent: string) => path === parent || path.startsWith(`${parent}/`);
  return under("/system") && !SHARED.some(under);
}

// canOpen answers for a menu entry. An unknown role (still loading) counts as a
// member, so an admin entry never appears and then vanishes.
export function canOpen(pathname: string, role: UserRole | undefined): boolean {
  return !isAdminPage(pathname) || isAdmin(role);
}

// canChangeFile mirrors the server's rule for the workspace: a member changes
// what is inside the folders "tasks" and "sessions", not those folders.
export function canChangeFile(path: string, role: UserRole | undefined): boolean {
  return isAdmin(role) || path.includes("/");
}
