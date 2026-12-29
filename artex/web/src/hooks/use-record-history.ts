"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

import { replaceEqualDeep } from "@tanstack/react-query";

import { recordHistoryCache } from "@/hooks/record-history-cache";
import { useQueryState } from "@/hooks/use-query-state";

export function useRecordHistory<T extends { id: string | number }>(
  key: string,
  rows: readonly T[],
  { keepUrlSelection = false } = {},
) {
  const pathname = usePathname();
  const [id, setID] = useQueryState(key, "");
  const prefix = `${pathname}:${key}:`;
  const cached = recordHistoryCache.get<T>(prefix + id);
  const row = rows.find((row) => String(row.id) === id);
  const selected = row ? replaceEqualDeep(cached, row) : (cached ?? null);
  const remembered = cached !== undefined || keepUrlSelection;
  React.useEffect(() => {
    if (selected && remembered) recordHistoryCache.remember(prefix + String(selected.id), selected);
  }, [prefix, selected, remembered]);
  const select = React.useCallback(
    (row: T | null) => {
      if (row) {
        recordHistoryCache.remember(prefix + String(row.id), row);
      }
      setID(row === null ? "" : String(row.id));
    },
    [prefix, setID],
  );
  const evict = React.useCallback(
    (predicate?: (row: T) => boolean) => {
      recordHistoryCache.evict<T>(prefix, predicate);
    },
    [prefix],
  );
  return [selected, select, evict] as const;
}
