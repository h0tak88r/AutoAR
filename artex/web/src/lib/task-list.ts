// Helpers of the Tasks page. Its task list carries only an excerpt of a long
// goal (goal_truncated); the full text is on the server.
import type { Task } from "@/lib/types";

// How long the search field must rest before the server is asked.
export const GOAL_SEARCH_DELAY_MS = 250;
// How long the pointer must rest on a goal before the full text is loaded.
export const GOAL_HOVER_DELAY_MS = 200;

export type TaskSearch = {
  /** Trimmed, from foldText; empty = no search. */
  query: string;
  /** The goals that were searched, from excerptKey; empty = the list had them all. */
  excerpts: string;
  /** Tasks whose full goal contains the query, found by the server. */
  goalIDs: ReadonlySet<string>;
  /** Why the server did not search the goals; the other fields still match. */
  error?: string;
};

export const NO_TASK_SEARCH: TaskSearch = { query: "", excerpts: "", goalIDs: new Set() };

// foldText lowers s for the search exactly as foldGoal in server/task_list.go, so
// that a goal is found the same way whether the list has all of it or an excerpt.
export function foldText(s: string): string {
  return s.toLowerCase().replaceAll("ς", "σ").replaceAll("i\u0307", "i");
}

// isCurrentSearch tells whether search answers text for the goals now in the list.
// If not, the rows it gives are those of an older search.
export function isCurrentSearch(search: TaskSearch, text: string, excerpts: string): boolean {
  return search.query === foldText(text.trim()) && (!search.query || search.excerpts === excerpts);
}

// matchesTaskSearch looks for the query in the name, category, description,
// goal and ID. For an excerpt only the server's answer counts: the text the
// excerpt lacks may match, and its "…" is not part of the goal.
export function matchesTaskSearch(task: Task, { query, goalIDs }: TaskSearch): boolean {
  if (!query) return true;
  return (
    foldText(task.name ?? "").includes(query) ||
    foldText(task.category_name ?? "").includes(query) ||
    foldText(task.description).includes(query) ||
    (task.goal_truncated ? goalIDs.has(task.id) : foldText(task.goal).includes(query)) ||
    foldText(task.id).includes(query)
  );
}

// excerptKey identifies the full goals behind the excerpts in the list; it is
// empty when every goal is complete. A search has to be repeated only when it changes.
export function excerptKey(tasks: Task[]): string {
  const cut = tasks.filter((task) => task.goal_truncated).map((task) => [task.id, task.goal_hash ?? ""]);
  return cut.length > 0 ? JSON.stringify(cut.sort(([a], [b]) => (a < b ? -1 : 1))) : "";
}

// startTaskSearch reports the search for text once: at once when no goal is an
// excerpt (excerpts, from excerptKey, is empty), else after a pause in typing and the
// server's answer or failure. The returned function cancels it; call it before the
// next search.
export function startTaskSearch(
  text: string,
  excerpts: string,
  searchGoals: (query: string, signal: AbortSignal) => Promise<string[]>,
  onResult: (search: TaskSearch) => void,
): () => void {
  const trimmed = text.trim();
  const query = foldText(trimmed);
  if (!query || !excerpts) {
    onResult(query ? { query, excerpts, goalIDs: new Set() } : NO_TASK_SEARCH);
    return () => undefined;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => {
    searchGoals(trimmed, controller.signal)
      .then((ids) => {
        if (!controller.signal.aborted) onResult({ query, excerpts, goalIDs: new Set(ids) });
      })
      .catch((error: Error) => {
        if (!controller.signal.aborted) onResult({ query, excerpts, goalIDs: new Set(), error: error.message });
      });
  }, GOAL_SEARCH_DELAY_MS);
  return () => {
    clearTimeout(timer);
    controller.abort();
  };
}

// loadFullGoal returns the whole goal of a listed task, with a request only
// when the list has an excerpt.
export async function loadFullGoal(task: Task, fetchTask: (id: string) => Promise<Task>): Promise<string> {
  return task.goal_truncated ? (await fetchTask(task.id)).goal : task.goal;
}

export type LoadedGoal = { hash?: string; goal: string };

// shownGoal is the full goal while it was loaded for the current goal_hash, else
// the text in the list.
export function shownGoal(task: Task, loaded: LoadedGoal | undefined): string {
  return task.goal_truncated && loaded && loaded.hash === task.goal_hash ? loaded.goal : task.goal;
}
