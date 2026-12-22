// linkedSession reads ?session=. The Sessions tab and the graph write a session's id there
// (s-main-<n>, s-planner, or the id of a worker's intent). The cards of the agents at work, the
// question banner and the notifications AutoAR has sent write its store key (main:<n>, plan,
// intent:<id>). Both open the session; any other text comes back as it is.
export function linkedSession(name: string): { id: string; key: string } {
  if (name === "plan" || name === "s-planner") return { id: "s-planner", key: "plan" };
  const segment = /^(?:main:|s-main-)(\d+)$/.exec(name)?.[1];
  if (segment) return { id: `s-main-${segment}`, key: `main:${segment}` };
  const intent = /^(?:intent:)?(\d+)$/.exec(name)?.[1];
  if (intent) return { id: intent, key: `intent:${intent}` };
  return { id: name, key: name };
}
