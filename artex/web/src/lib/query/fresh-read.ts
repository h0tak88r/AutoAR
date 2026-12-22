import {
  isCancelledError,
  matchQuery,
  type QueryClient,
  type QueryFilters,
  type QueryKey,
} from "@tanstack/react-query";

export type ReadState = { fresh: boolean; seen: boolean };

export type FreshReadHandlers = {
  onChange: (queryKey: QueryKey, state: ReadState) => void;
  onFailed: (queryKey: QueryKey, error: Error, retry: () => Promise<void>) => void;
};

export function watchFreshRead(
  client: QueryClient,
  queryKey: QueryKey,
  { onChange, onFailed }: FreshReadHandlers,
  { exact = true }: { exact?: boolean } = {},
) {
  const filters: QueryFilters = { queryKey, exact };
  const read = () => client.cancelQueries(filters).then(() => client.refetchQueries(filters));
  const started = new Set<string>();
  const seen = new Set<string>();
  const stop = client.getQueryCache().subscribe((event) => {
    if (event.type !== "updated" || !matchQuery(filters, event.query)) return;
    const { action, query } = event;
    const hash = query.queryHash;
    if (action.type === "fetch") {
      started.add(hash);
    } else if (action.type === "success" && !action.manual && started.has(hash)) {
      seen.add(hash);
      onChange(query.queryKey, { fresh: true, seen: true });
    } else if (action.type === "error" && started.has(hash) && !isCancelledError(action.error)) {
      onChange(query.queryKey, { fresh: false, seen: seen.has(hash) });
      const retry = () =>
        client
          .cancelQueries({ queryKey: query.queryKey, exact: true })
          .then(() => client.refetchQueries({ queryKey: query.queryKey, exact: true }));
      onFailed(query.queryKey, action.error as Error, retry);
    }
  });
  void read();
  return { read, stop };
}
