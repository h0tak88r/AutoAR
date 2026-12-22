import { mergePatch } from "./slice";

function same(a: unknown, b: unknown): boolean {
  return Object.is(a, b) || (typeof a === "object" && JSON.stringify(a) === JSON.stringify(b));
}

/** Moves a draft from the server values it started from (`base`) to newer ones, keeping the fields the user changed. */
export function rebaseDraft<T extends object>(draft: T, base: T, next: T): T {
  const changes: Partial<T> = {};
  for (const key of Object.keys(next) as (keyof T)[]) {
    if (same(draft[key], base[key]) && !same(draft[key], next[key])) changes[key] = next[key];
  }
  return mergePatch(draft, changes);
}
