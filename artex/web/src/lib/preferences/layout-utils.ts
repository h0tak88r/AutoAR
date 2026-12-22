/** A retired or missing preference must not leave the DOM and the store with different values. */
export function readPreferenceAttribute<T extends string>(
  root: Pick<Element, "getAttribute" | "setAttribute">,
  name: string,
  allowed: readonly T[],
  fallback: T,
): T {
  const raw = root.getAttribute(name);
  const value = allowed.find((option) => option === raw);
  if (value !== undefined) return value;
  root.setAttribute(name, fallback);
  return fallback;
}

export function applyContentLayout(value: "centered" | "full-width") {
  const root = document.documentElement;
  root.setAttribute("data-content-layout", value);
}

export function applyNavbarStyle(value: "sticky" | "scroll") {
  const root = document.documentElement;
  root.setAttribute("data-navbar-style", value);
}

export function applySidebarVariant(value: string) {
  const root = document.documentElement;
  root.setAttribute("data-sidebar-variant", value);
}

export function applySidebarCollapsible(value: string) {
  const root = document.documentElement;
  root.setAttribute("data-sidebar-collapsible", value);
}

export function applyFont(value: string) {
  const root = document.documentElement;
  root.setAttribute("data-font", value);
}
