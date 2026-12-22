import {
  type InvalidateQueryFilters,
  QueryCache,
  QueryClient,
  type QueryFilters,
  type QueryKey,
  type Updater,
} from "@tanstack/react-query";

export function createQueryClient() {
  return new QueryClient({
    queryCache: new QueryCache({
      onError: (error, query) => console.error(`Failed to load ${JSON.stringify(query.queryKey)}:`, error),
    }),
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        networkMode: "always",
      },
      mutations: {
        retry: false,
        networkMode: "always",
      },
    },
  });
}

export const POLL = { refetchOnWindowFocus: true } as const;

export type WriteOptions = { restart?: boolean };

export async function writeQueryData<T>(
  client: QueryClient,
  queryKey: QueryKey,
  updater: Updater<T | undefined, T | undefined>,
  options?: WriteOptions,
) {
  await writeQueriesData(client, { queryKey, exact: true }, updater, options);
}

async function writeQueriesData<T>(
  client: QueryClient,
  filters: QueryFilters,
  updater: Updater<T | undefined, T | undefined>,
  { restart = true }: WriteOptions = {},
) {
  const interrupted = client
    .getQueryCache()
    .findAll(filters)
    .filter((query) => query.state.fetchStatus === "fetching");
  await client.cancelQueries(filters);
  client.setQueriesData<T>(filters, updater);
  if (!restart) return;
  for (const query of interrupted) void client.refetchQueries({ queryKey: query.queryKey, exact: true });
}

export async function refreshQueries(client: QueryClient, filters: InvalidateQueryFilters) {
  if (filters.refetchType !== "none") await client.cancelQueries(filters);
  await client.invalidateQueries(filters);
}
